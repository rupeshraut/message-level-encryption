package io.mle.testing;

import java.io.IOException;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import jdk.jfr.Recording;
import jdk.jfr.consumer.RecordedEvent;
import jdk.jfr.consumer.RecordedFrame;
import jdk.jfr.consumer.RecordingFile;

/**
 * Test helper for running library code on virtual threads while the library itself is compiled for
 * Java 17. Virtual-thread APIs are reached by reflection, so this compiles with {@code --release 17};
 * callers skip their test on older runtimes with {@code assumeTrue(VirtualThreads.available())}.
 *
 * <p>{@link #runAndReportPinning} records the JFR event {@code jdk.VirtualThreadPinned}, which the JDK
 * emits when a virtual thread blocks while it cannot unmount from its carrier (on Java 21-23 that is
 * any blocking call inside {@code synchronized}; Java 24+ only pins in native frames).
 */
public final class VirtualThreads {

    private VirtualThreads() {}

    private static boolean isJdk(String type) {
        return type.startsWith("java.") || type.startsWith("javax.") || type.startsWith("jdk.")
                || type.startsWith("sun.") || type.startsWith("com.sun.");
    }

    /** True on Java 21 or later. */
    public static boolean available() {
        return Runtime.version().feature() >= 21;
    }

    /** {@code Executors.newVirtualThreadPerTaskExecutor()}, via reflection. */
    public static ExecutorService newPerTaskExecutor() {
        try {
            Method m = Executors.class.getMethod("newVirtualThreadPerTaskExecutor");
            return (ExecutorService) m.invoke(null);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("Virtual threads need Java 21 or later", e);
        }
    }

    /** {@code Thread.currentThread().isVirtual()}, via reflection; false before Java 21. */
    public static boolean isCurrentThreadVirtual() {
        try {
            return (Boolean) Thread.class.getMethod("isVirtual").invoke(Thread.currentThread());
        } catch (ReflectiveOperationException e) {
            return false;
        }
    }

    /** Runs {@code tasks} copies of {@code task} concurrently, one virtual thread each, and returns the results. */
    public static <T> List<T> runConcurrently(int tasks, Callable<T> task) throws Exception {
        // ExecutorService is AutoCloseable only from Java 19, so no try-with-resources at --release 17.
        ExecutorService pool = newPerTaskExecutor();
        try {
            List<Future<T>> futures = new ArrayList<>();
            for (int i = 0; i < tasks; i++) {
                futures.add(pool.submit(() -> {
                    if (!isCurrentThreadVirtual()) {
                        throw new IllegalStateException("not on a virtual thread");
                    }
                    return task.call();
                }));
            }
            List<T> out = new ArrayList<>();
            for (Future<T> f : futures) {
                out.add(f.get(60, TimeUnit.SECONDS));
            }
            return out;
        } finally {
            pool.shutdownNow();
        }
    }

    /**
     * Runs {@code work} while JFR records carrier pinning, and returns one entry per pinning event in
     * which library code is the code that blocked: the innermost frame outside the JDK is an
     * {@code io.mle} class. Pinning inside a third-party client (for example a JMS provider's own
     * {@code synchronized} blocks) is the provider's, and not reported. Empty means no pinning.
     */
    public static List<String> runAndReportPinning(Callable<?> work) throws Exception {
        Path file = Files.createTempFile("mle-pinning", ".jfr");
        try (Recording rec = new Recording()) {
            rec.enable("jdk.VirtualThreadPinned").withThreshold(Duration.ZERO).withStackTrace();
            rec.start();
            work.call();
            rec.stop();
            rec.dump(file);
            List<String> pinned = new ArrayList<>();
            for (RecordedEvent e : RecordingFile.readAllEvents(file)) {
                if (e.getStackTrace() == null) {
                    continue;
                }
                StringBuilder frames = new StringBuilder();
                String blocker = null;
                for (RecordedFrame f : e.getStackTrace().getFrames()) {
                    String type = f.getMethod().getType().getName();
                    frames.append("\n    at ").append(type).append('.').append(f.getMethod().getName());
                    if (blocker == null && !isJdk(type)) {
                        blocker = type;
                    }
                }
                if (blocker != null && blocker.startsWith("io.mle.")) {
                    pinned.add("pinned for " + e.getDuration().toMillis() + " ms" + frames);
                }
            }
            return pinned;
        } finally {
            try {
                Files.deleteIfExists(file);
            } catch (IOException ignored) {
                // temp file
            }
        }
    }
}

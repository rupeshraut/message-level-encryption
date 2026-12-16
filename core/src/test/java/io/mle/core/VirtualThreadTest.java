package io.mle.core;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.mle.core.key.KeyProviders;
import io.mle.core.key.KeyProviders.TestParties;
import io.mle.testing.VirtualThreads;
import java.util.List;
import java.util.UUID;
import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The library targets Java 17 but must behave on Java 21+ virtual threads: correct under heavy
 * concurrency and without pinning carrier threads. Skipped on Java 17-20.
 */
class VirtualThreadTest {

    private static TestParties parties;

    @BeforeAll
    static void keys() {
        parties = KeyProviders.generateTestParties();
    }

    @BeforeEach
    void requireVirtualThreads() {
        assumeTrue(VirtualThreads.available(), "virtual threads need Java 21+");
    }

    @Test
    void protectAndUnprotectOnManyVirtualThreadsWithReplayCache() throws Exception {
        PayloadProtector alice = PayloadProtector.builder().keyProvider(parties.alice()).build();
        PayloadProtector bob = PayloadProtector.builder().keyProvider(parties.bob())
                .replayCache(new InMemoryReplayCache()).build();

        List<String> pinned = VirtualThreads.runAndReportPinning(() -> VirtualThreads.runConcurrently(200, () -> {
            String msg = "pay " + UUID.randomUUID();
            byte[] back = bob.unprotect(alice.protect(msg.getBytes(UTF_8)));
            assertThat(new String(back, UTF_8)).isEqualTo(msg);
            return back;
        }));

        assertThat(pinned).isEmpty();
    }

    @Test
    void jdbcReplayCacheOnVirtualThreadsRejectsEachReplayExactlyOnce() throws Exception {
        JdbcDataSource ds = new JdbcDataSource();
        ds.setURL("jdbc:h2:mem:vt-replay;DB_CLOSE_DELAY=-1");
        JdbcReplayCache cache = new JdbcReplayCache(ds);
        cache.createTableIfMissing();
        PayloadProtector alice = PayloadProtector.builder().keyProvider(parties.alice()).build();
        PayloadProtector bob = PayloadProtector.builder().keyProvider(parties.bob()).replayCache(cache).build();
        String jose = alice.protect("once".getBytes(UTF_8));

        // The same message delivered 50 times at once: exactly one delivery is accepted.
        List<Boolean> accepted = VirtualThreads.runConcurrently(50, () -> {
            try {
                bob.unprotect(jose);
                return true;
            } catch (MleException e) {
                return false;
            }
        });

        assertThat(accepted).containsOnlyOnce(true);
    }
}

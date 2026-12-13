package io.mle.core;

import java.time.Clock;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/** Thread-safe in-memory {@link ReplayCache} for a single application instance. */
public final class InMemoryReplayCache implements ReplayCache {

    private static final int PURGE_EVERY = 1024;

    private final Map<String, Instant> seen = new ConcurrentHashMap<>();
    private final AtomicInteger calls = new AtomicInteger();
    private final Clock clock;
    private final int maxEntries;

    public InMemoryReplayCache() {
        this(Clock.systemUTC(), 1_000_000);
    }

    /**
     * @param maxEntries upper bound to protect memory; when full, new ids are rejected as replays
     *                   (fail closed) until old ids expire
     */
    public InMemoryReplayCache(Clock clock, int maxEntries) {
        this.clock = clock;
        this.maxEntries = maxEntries;
    }

    @Override
    public boolean markIfFirstSeen(String messageId, Instant expiresAt) {
        Instant now = clock.instant();
        if (calls.incrementAndGet() % PURGE_EVERY == 0 || seen.size() >= maxEntries) {
            seen.values().removeIf(exp -> exp.isBefore(now));
        }
        if (seen.size() >= maxEntries) {
            return false;
        }
        Instant previous = seen.putIfAbsent(messageId, expiresAt);
        if (previous == null) {
            return true;
        }
        if (previous.isBefore(now)) {
            return seen.replace(messageId, previous, expiresAt);
        }
        return false;
    }

    @Override
    public boolean isSeen(String messageId) {
        Instant exp = seen.get(messageId);
        return exp != null && !exp.isBefore(clock.instant());
    }

    @Override
    public boolean supportsLookup() {
        return true;
    }

    int size() {
        return seen.size();
    }
}

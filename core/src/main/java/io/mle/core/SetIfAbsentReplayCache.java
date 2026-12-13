package io.mle.core;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * Shared {@link ReplayCache} on any key-value store with an atomic "set if absent, with expiry"
 * operation, typically Redis {@code SET key 1 NX PX ttl}. No client library is needed here; pass
 * the operation of the client you already use:
 *
 * <pre>{@code
 * // Spring Data Redis
 * new SetIfAbsentReplayCache((key, ttl) -> Boolean.TRUE.equals(redis.opsForValue().setIfAbsent(key, "1", ttl)));
 * // Lettuce
 * new SetIfAbsentReplayCache((key, ttl) -> "OK".equals(sync.set(key, "1", SetArgs.Builder.nx().px(ttl.toMillis()))));
 * // Jedis
 * new SetIfAbsentReplayCache((key, ttl) -> "OK".equals(jedis.set(key, "1", SetParams.setParams().nx().px(ttl.toMillis()))));
 * }</pre>
 *
 * Keys are {@code prefix + jti}; the store expires them, so nothing needs purging. If the store is
 * unreachable the exception propagates and the message is not accepted (fail closed).
 */
public final class SetIfAbsentReplayCache implements ReplayCache {

    /** Atomic set-if-absent with expiry. Returns true when the key was set (not present before). */
    @FunctionalInterface
    public interface SetIfAbsent {
        boolean setIfAbsent(String key, Duration ttl);
    }

    public static final String DEFAULT_PREFIX = "mle:jti:";

    private final SetIfAbsent store;
    private final String prefix;
    private final Clock clock;

    public SetIfAbsentReplayCache(SetIfAbsent store) {
        this(store, DEFAULT_PREFIX, Clock.systemUTC());
    }

    public SetIfAbsentReplayCache(SetIfAbsent store, String prefix, Clock clock) {
        this.store = Objects.requireNonNull(store, "store");
        this.prefix = Objects.requireNonNull(prefix, "prefix");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public boolean markIfFirstSeen(String messageId, Instant expiresAt) {
        Duration ttl = Duration.between(clock.instant(), expiresAt);
        if (ttl.compareTo(Duration.ofSeconds(1)) < 0) {
            ttl = Duration.ofSeconds(1);
        }
        return store.setIfAbsent(prefix + messageId, ttl);
    }
}

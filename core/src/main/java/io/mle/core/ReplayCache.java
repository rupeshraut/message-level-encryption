package io.mle.core;

import java.time.Instant;

/**
 * Remembers message ids ({@code jti}) that were already accepted, so a captured message cannot be
 * delivered twice. Only ids within the message age window need to be kept: older messages are
 * rejected by the timestamp check anyway.
 *
 * <p>{@link InMemoryReplayCache} works for a single instance. With several instances behind a
 * load balancer or in a consumer group, implement this on a shared store (Redis {@code SET NX PX},
 * a database unique key) so a replay to another instance is caught too.
 */
@FunctionalInterface
public interface ReplayCache {

    /**
     * Records {@code messageId} and returns {@code true} if it had not been seen, or {@code false}
     * if it is a replay. Must be atomic.
     *
     * @param expiresAt after this instant the id may be forgotten
     */
    boolean markIfFirstSeen(String messageId, Instant expiresAt);

    /**
     * Whether {@code messageId} was recorded and has not expired, without recording it. Used with
     * {@link DuplicateMarking#AFTER_PROCESSING}. Only available when {@link #supportsLookup()} is true.
     */
    default boolean isSeen(String messageId) {
        throw new UnsupportedOperationException(getClass().getName() + " cannot look up ids without recording them");
    }

    /** Whether {@link #isSeen(String)} is implemented. */
    default boolean supportsLookup() {
        return false;
    }
}

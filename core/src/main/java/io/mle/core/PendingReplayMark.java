package io.mle.core;

import java.time.Instant;
import java.util.Objects;

/**
 * A message id that passed the duplicate check but is not recorded yet, because its route records
 * ids only after the message was processed ({@link DuplicateMarking#AFTER_PROCESSING}). Hand it to
 * {@link PayloadProtector#confirmProcessed(PendingReplayMark)} once the listener has finished; if the
 * consumer crashes first, the broker redelivers the message and it is accepted again.
 *
 * @param messageId the message's {@code jti}
 * @param expiresAt until when the id must be remembered
 */
public record PendingReplayMark(String messageId, Instant expiresAt) {

    public PendingReplayMark {
        Objects.requireNonNull(messageId, "messageId");
        Objects.requireNonNull(expiresAt, "expiresAt");
    }

    /** Compact text form for a record header or message property: {@code <expires epoch ms>:<jti>}. */
    public String encode() {
        return expiresAt.toEpochMilli() + ":" + messageId;
    }

    /** Parses {@link #encode()} output; returns {@code null} for anything else. */
    public static PendingReplayMark decode(String value) {
        if (value == null) {
            return null;
        }
        int i = value.indexOf(':');
        if (i <= 0 || i == value.length() - 1) {
            return null;
        }
        try {
            return new PendingReplayMark(value.substring(i + 1), Instant.ofEpochMilli(Long.parseLong(value.substring(0, i))));
        } catch (NumberFormatException e) {
            return null;
        }
    }
}

package io.mle.core;

import java.util.Arrays;
import java.util.Map;
import java.util.Objects;

/**
 * Result of {@link PayloadProtector#unprotectWithHeaders(String)}.
 *
 * @param payload      the original plaintext bytes
 * @param headers      custom (non-registered) header parameters the sender added
 * @param signerKeyId  kid of the key that signed the payload, or {@code null} if it was not signed
 *                     or the header carried no kid
 * @param signed       whether a JWS signature was present and verified
 * @param encrypted    whether the payload arrived JWE-encrypted
 * @param pendingMark  set when the route records message ids only after processing
 *                     ({@link DuplicateMarking#AFTER_PROCESSING}): pass it to
 *                     {@link PayloadProtector#confirmProcessed(PendingReplayMark)} when done; otherwise {@code null}
 */
public record UnprotectedPayload(
        byte[] payload, Map<String, Object> headers, String signerKeyId, boolean signed, boolean encrypted,
        PendingReplayMark pendingMark) {

    public UnprotectedPayload {
        payload = Objects.requireNonNull(payload, "payload").clone();
        headers = Map.copyOf(Objects.requireNonNull(headers, "headers"));
    }

    public UnprotectedPayload(byte[] payload, Map<String, Object> headers, String signerKeyId, boolean signed,
                              boolean encrypted) {
        this(payload, headers, signerKeyId, signed, encrypted, null);
    }

    UnprotectedPayload withPendingMark(PendingReplayMark mark) {
        return new UnprotectedPayload(payload, headers, signerKeyId, signed, encrypted, mark);
    }

    @Override
    public byte[] payload() {
        return payload.clone();
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof UnprotectedPayload other
                && Arrays.equals(payload, other.payload)
                && headers.equals(other.headers)
                && Objects.equals(signerKeyId, other.signerKeyId)
                && signed == other.signed
                && encrypted == other.encrypted
                && Objects.equals(pendingMark, other.pendingMark);
    }

    @Override
    public int hashCode() {
        return Objects.hash(Arrays.hashCode(payload), headers, signerKeyId, signed, encrypted, pendingMark);
    }

    @Override
    public String toString() {
        return "UnprotectedPayload[bytes=" + payload.length + ", headers=" + headers.keySet()
                + ", signerKeyId=" + signerKeyId + ", signed=" + signed + ", encrypted=" + encrypted
                + (pendingMark != null ? ", pendingMark=" + pendingMark.messageId() : "") + "]";
    }
}

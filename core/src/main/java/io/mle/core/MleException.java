package io.mle.core;

import java.util.Objects;

/**
 * Raised when a payload cannot be protected or unprotected. Unchecked so that interceptors
 * in any framework can let it propagate or map it to a transport-specific error.
 */
public class MleException extends RuntimeException {

    /** Why the operation failed. Lets callers map failures without parsing messages. */
    public enum Reason {
        /** The input is not a valid JOSE compact serialization or has an unexpected structure. */
        MALFORMED,
        /** The algorithm or encryption method in the header is not on the allow list. */
        ALGORITHM_NOT_ALLOWED,
        /** No key matched the header (kid) or the configured key ids. */
        KEY_NOT_FOUND,
        /** The JWS signature did not verify. */
        SIGNATURE_INVALID,
        /** JWE decryption failed (wrong key, tampered ciphertext or authentication tag). */
        DECRYPTION_FAILED,
        /** Signing or encryption failed on the outbound side. */
        PROTECTION_FAILED,
        /** Inbound payload was not protected while protection is required. */
        UNPROTECTED_PAYLOAD,
        /** The message timestamp ({@code iat}) is missing, too old or too far in the future. */
        EXPIRED,
        /** The message id ({@code jti}) was already accepted: a replay. */
        REPLAYED,
        /** The message is valid, but its signer is not on the allow-list of the route it arrived on. */
        SENDER_NOT_ALLOWED,
        /**
         * The message is valid, but was signed for another recipient key ({@code rjkt}) or another Kafka
         * topic / JMS destination ({@code dst}): it was forwarded or re-published.
         */
        MISDIRECTED
    }

    private final Reason reason;

    public MleException(Reason reason, String message) {
        super(message);
        this.reason = Objects.requireNonNull(reason, "reason");
    }

    public MleException(Reason reason, String message, Throwable cause) {
        super(message, cause);
        this.reason = Objects.requireNonNull(reason, "reason");
    }

    public Reason reason() {
        return reason;
    }
}

package io.mle.core;

/** What {@link PayloadProtector#protect(byte[])} produces. */
public enum ProtectionMode {
    /**
     * Sign with JWS, then encrypt the JWS compact string with JWE (nested, {@code cty: "JWT"}).
     * Gives confidentiality, integrity and sender authentication. The default.
     */
    SIGN_THEN_ENCRYPT,
    /** JWE only: confidentiality and integrity, but no proof of who sent it. */
    ENCRYPT_ONLY,
    /** JWS only: integrity and sender authentication, payload readable by anyone (base64url). */
    SIGN_ONLY
}

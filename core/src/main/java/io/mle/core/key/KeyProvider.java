package io.mle.core.key;

import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.jwk.JWK;

/**
 * Supplies keys to a {@link io.mle.core.PayloadProtector}. Implement it to plug in any key
 * source (JWKS files, a Java KeyStore, HSM/KMS lookups, a remote JWKS endpoint).
 *
 * <p>"Own" keys are this application's private keys; "peer" keys are the other side's public keys.
 * Methods are called on every message, so implementations should cache and be thread-safe.
 * Throw {@link io.mle.core.MleException} with reason {@code KEY_NOT_FOUND} when nothing matches.
 */
public interface KeyProvider {

    /** Own private key used to sign outbound payloads. Its {@code kid} is put in the JWS header. */
    JWK signingKey();

    /** Peer public key used to encrypt outbound payloads. Its {@code kid} is put in the JWE header. */
    JWK encryptionKey();

    /** Peer public key that verifies an inbound signature, usually chosen by {@code header.getKeyID()}. */
    JWK verificationKey(JWSHeader header);

    /** Own private key that decrypts an inbound payload, usually chosen by {@code header.getKeyID()}. */
    JWK decryptionKey(JWEHeader header);
}

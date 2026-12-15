package io.mle.core.key;

import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.jwk.JWK;
import io.mle.core.MleException;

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

    /**
     * Peer public key with the given kid, used to encrypt to one partner when an application talks
     * to several (see {@link io.mle.core.route.Routes}). {@code null} means the default
     * {@link #encryptionKey()}. Should return the same instance for the same key between refreshes,
     * so the protector's per-key crypto cache stays warm.
     */
    default JWK encryptionKey(String kid) {
        if (kid == null) {
            return encryptionKey();
        }
        JWK key = encryptionKey();
        if (kid.equals(key.getKeyID())) {
            return key;
        }
        throw new MleException(MleException.Reason.KEY_NOT_FOUND,
                "This KeyProvider cannot select peer encryption keys by kid ('" + kid + "')");
    }

    /** Peer public key that verifies an inbound signature, usually chosen by {@code header.getKeyID()}. */
    JWK verificationKey(JWSHeader header);

    /** Own private key that decrypts an inbound payload, usually chosen by {@code header.getKeyID()}. */
    JWK decryptionKey(JWEHeader header);

    /**
     * How to use own private keys that cannot leave their device, such as HSM keys. {@code null}
     * (the default) means the keys are ordinary in-memory keys and Nimbus uses them directly.
     */
    default PrivateKeyCrypto privateKeyCrypto() {
        return null;
    }
}

package io.mle.core.key;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEDecrypter;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.jwk.JWK;

/**
 * Builds signers and decrypters for own private keys that the default Nimbus classes cannot use as
 * they are: keys held in an HSM or smart card (non-extractable PKCS#11 handles), or keys behind a
 * cloud KMS. A {@link KeyProvider} returns one from {@link KeyProvider#privateKeyCrypto()}.
 *
 * <p>The protector caches what these methods return per key, so they are called once per key and
 * algorithm, not once per message. The returned objects must be thread-safe.
 */
public interface PrivateKeyCrypto {

    /**
     * Signer for an own signing key, or {@code null} to let the protector build its default one.
     *
     * @param key the key from {@link KeyProvider#signingKey()}
     */
    JWSSigner signer(JWK key) throws JOSEException;

    /**
     * Decrypter for an own decryption key, or {@code null} to let the protector build its default one.
     *
     * @param key the key from {@link KeyProvider#decryptionKey}
     * @param alg the JWE key management algorithm of the inbound message
     */
    JWEDecrypter decrypter(JWK key, JWEAlgorithm alg) throws JOSEException;
}

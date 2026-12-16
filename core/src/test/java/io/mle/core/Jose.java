package io.mle.core;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.RSADecrypter;
import com.nimbusds.jose.crypto.RSAEncrypter;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWK;
import io.mle.core.key.KeyProvider;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;

/** Raw Nimbus helpers for tests that act as an attacker or an older sender. */
final class Jose {

    private Jose() {
    }

    static byte[] decryptToInner(KeyProvider keys, String jwe) {
        try {
            JWEObject o = JWEObject.parse(jwe);
            o.decrypt(new RSADecrypter(keys.decryptionKey(o.getHeader()).toRSAKey()));
            return o.getPayload().toBytes();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static String encryptTo(JWK recipient, String innerJws) {
        try {
            JWEObject o = new JWEObject(new JWEHeader.Builder(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM)
                    .keyID(recipient.getKeyID()).contentType("JOSE").build(), new Payload(innerJws));
            o.encrypt(new RSAEncrypter(recipient.toRSAKey()));
            return o.serialize();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** A sign-then-encrypt message as version 1 senders made it: iat and jti, no binding headers. */
    static String legacy(KeyProvider sender, String recipientKid, byte[] payload) {
        try {
            JWK sig = sender.signingKey();
            JWSObject jws = new JWSObject(new JWSHeader.Builder(JWSAlgorithm.PS256).keyID(sig.getKeyID())
                    .customParams(Map.of("iat", Instant.now().getEpochSecond(), "jti", UUID.randomUUID().toString()))
                    .build(), new Payload(payload));
            jws.sign(new RSASSASigner(sig.toRSAKey()));
            return encryptTo(sender.encryptionKey(recipientKid), jws.serialize());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}

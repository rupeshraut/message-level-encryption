package io.mle.core.key.hsm;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.RSAEncrypter;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import java.security.MessageDigest;
import java.security.Provider;
import java.security.Security;
import java.util.Base64;
import org.junit.jupiter.api.Test;

/** The raw-RSA OAEP path with a software key, so it runs without an HSM. */
class HsmRsaOaepDecrypterTest {

    private static final Provider SUN_JCE = Security.getProvider("SunJCE");

    @Test
    void rawRsaModeDecryptsWhatNimbusEncrypts() throws Exception {
        RSAKey key = new RSAKeyGenerator(3072).keyID("app-enc-t1").generate();
        for (String algName : new String[] {"RSA-OAEP-256", "RSA-OAEP", "RSA-OAEP-384", "RSA-OAEP-512"}) {
            JWEAlgorithm alg = JWEAlgorithm.parse(algName);
            for (EncryptionMethod enc : new EncryptionMethod[] {EncryptionMethod.A256GCM, EncryptionMethod.A128CBC_HS256}) {
            JWEObject jwe = new JWEObject(new JWEHeader(alg, enc), new Payload("hello " + algName));
            jwe.encrypt(new RSAEncrypter(key.toRSAPublicKey()));

            JWEObject received = JWEObject.parse(jwe.serialize());
            HsmRsaOaepDecrypter decrypter = new HsmRsaOaepDecrypter(key.toPrivateKey(), 384, SUN_JCE, alg,
                    HsmRsaOaepDecrypter.Mode.RAW_RSA);
            received.decrypt(decrypter);
            assertThat(received.getPayload().toString()).isEqualTo("hello " + algName);
            }
        }
    }

    @Test
    void tamperedEncryptedKeyFailsLikeATamperedCiphertext() throws Exception {
        RSAKey key = new RSAKeyGenerator(2048).generate();
        JWEObject jwe = new JWEObject(new JWEHeader(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM), new Payload("x"));
        jwe.encrypt(new RSAEncrypter(key.toRSAPublicKey()));
        String[] parts = jwe.serialize().split("\\.");
        byte[] ek = Base64.getUrlDecoder().decode(parts[1]);
        ek[10] ^= 1;
        parts[1] = Base64.getUrlEncoder().withoutPadding().encodeToString(ek);

        JWEObject tampered = JWEObject.parse(String.join(".", parts));
        HsmRsaOaepDecrypter decrypter = new HsmRsaOaepDecrypter(key.toPrivateKey(), 256, SUN_JCE,
                JWEAlgorithm.RSA_OAEP_256, HsmRsaOaepDecrypter.Mode.RAW_RSA);
        assertThatThrownBy(() -> tampered.decrypt(decrypter))
                .isInstanceOf(JOSEException.class)
                .hasMessageContaining("AES/GCM"); // the content step fails, not the key unwrapping
    }

    @Test
    void oaepDecodeRejectsGarbage() throws Exception {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        assertThat(HsmRsaOaepDecrypter.oaepDecode(new byte[256], sha256)).isNull();
        byte[] notLeadingZero = new byte[256];
        notLeadingZero[0] = 1;
        assertThat(HsmRsaOaepDecrypter.oaepDecode(notLeadingZero, sha256)).isNull();
        assertThat(HsmRsaOaepDecrypter.oaepDecode(new byte[40], sha256)).isNull();
    }

    @Test
    void mgf1MatchesTheRfc8017Construction() throws Exception {
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        byte[] seed = "seed".getBytes();
        byte[] mask = HsmRsaOaepDecrypter.mgf1(sha1, seed, 30);
        sha1.update(seed);
        sha1.update(new byte[] {0, 0, 0, 0});
        byte[] first = sha1.digest();
        sha1.update(seed);
        sha1.update(new byte[] {0, 0, 0, 1});
        byte[] second = sha1.digest();
        assertThat(java.util.Arrays.copyOf(mask, 20)).isEqualTo(first);
        assertThat(java.util.Arrays.copyOfRange(mask, 20, 30)).isEqualTo(java.util.Arrays.copyOf(second, 10));
    }
}

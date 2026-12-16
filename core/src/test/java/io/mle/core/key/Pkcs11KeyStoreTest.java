package io.mle.core.key;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import io.mle.core.PayloadProtector;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPrivateKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.List;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;

/**
 * Private keys inside a PKCS#11 token (SoftHSM 2) never leave it, and the protector still signs and
 * decrypts with them. Runs only where SoftHSM 2 is installed and the build sets SOFTHSM2_CONF.
 */
class Pkcs11KeyStoreTest {

    @Test
    void signsAndDecryptsWithNonExportableHsmKeys() throws Exception {
        String lib = System.getenv().getOrDefault("MLE_SOFTHSM_LIB", "/usr/lib/softhsm/libsofthsm2.so");
        String confEnv = System.getenv("SOFTHSM2_CONF");
        assumeTrue(Files.exists(Path.of(lib)) && confEnv != null, "SoftHSM 2 not available");
        Path conf = Path.of(confEnv);
        Path tokens = conf.resolveSibling("tokens");
        if (Files.exists(tokens)) {
            try (var walk = Files.walk(tokens)) {
                walk.sorted(java.util.Comparator.reverseOrder()).forEach(f -> f.toFile().delete());
            }
        }
        Files.createDirectories(tokens);
        Files.writeString(conf, "directories.tokendir = " + tokens + "\nobjectstore.backend = file\n");
        ProcessBuilder pb = new ProcessBuilder("softhsm2-util", "--init-token", "--free", "--label", "mle",
                "--so-pin", "5678", "--pin", "1234").redirectErrorStream(true);
        pb.environment().put("SOFTHSM2_CONF", confEnv);
        Process p = pb.start();
        String out = new String(p.getInputStream().readAllBytes(), UTF_8);
        assumeTrue(p.waitFor() == 0, "softhsm2-util failed: " + out);

        KeyStore hsm = KeyProviders.loadPkcs11("--name=mle-test\nlibrary=" + lib + "\nslotListIndex=0\n"
                + "attributes(generate,*,*) = {\n CKA_TOKEN = true\n}\n"
                + "attributes(generate,CKO_PRIVATE_KEY,*) = {\n CKA_EXTRACTABLE = false\n CKA_SENSITIVE = true\n}\n"
                + "attributes(generate,CKO_PRIVATE_KEY,CKK_EC) = {\n CKA_DERIVE = true\n}\n"
                // The ECDH shared secret is read back to derive the content key (in software, as for any JWE).
                + "attributes(*,CKO_SECRET_KEY,*) = {\n CKA_SENSITIVE = false\n CKA_EXTRACTABLE = true\n}\n",
                "1234".toCharArray());
        // RSA signing key (PS256 in the HSM) and EC P-256 encryption key (ECDH-ES in the HSM). The JDK's
        // SunPKCS11 provider has no RSA-OAEP, so RSA decryption in an HSM needs the vendor's JCA provider.
        hsmKey(hsm, "bob-sig", "RSA", 2048, "SHA256withRSA");
        hsmKey(hsm, "bob-ec-sig", "EC", 256, "SHA256withECDSA");
        hsmKey(hsm, "bob-enc", "EC", 256, "SHA256withECDSA");
        assertThat(hsm.getKey("bob-sig", null)).isNotInstanceOf(RSAPrivateKey.class); // a handle, no key material

        RSAKey aliceSig = new RSAKeyGenerator(2048).keyID("alice-sig").keyUse(KeyUse.SIGNATURE).generate();
        RSAKey aliceEnc = new RSAKeyGenerator(2048).keyID("alice-enc").keyUse(KeyUse.ENCRYPTION).generate();
        JWKSet alicePublic = new JWKSet(List.<JWK>of(aliceSig, aliceEnc)).toPublicJWKSet();

        KeyStore aliceTrust = KeyStore.getInstance("PKCS12");
        aliceTrust.load(null, null);
        KeyProvider bob = JwkSetKeyProvider.builder().ownKeys(JWKSet.load(hsm, name -> null)).peerKeys(alicePublic)
                .signingKeyId("bob-sig").encryptionKeyId("alice-enc").build();
        KeyProvider alice = JwkSetKeyProvider.builder().ownKeys(new JWKSet(List.<JWK>of(aliceSig, aliceEnc)))
                .peerKeys(JWKSet.load(hsm, name -> null).toPublicJWKSet())
                .signingKeyId("alice-sig").encryptionKeyId("bob-enc").build();
        PayloadProtector bobSide = PayloadProtector.builder().keyProvider(bob).build();
        PayloadProtector aliceSide = PayloadProtector.builder().keyProvider(alice).build();

        byte[] message = "{\"amount\":42}".getBytes(UTF_8);
        assertThat(aliceSide.unprotect(bobSide.protect(message))).isEqualTo(message); // HSM signs (PS256)
        assertThat(bobSide.unprotect(aliceSide.protect(message))).isEqualTo(message); // HSM decrypts (ECDH-ES)

        KeyProvider bobEc = JwkSetKeyProvider.builder().ownKeys(JWKSet.load(hsm, name -> null)).peerKeys(alicePublic)
                .signingKeyId("bob-ec-sig").encryptionKeyId("alice-enc").build();
        assertThat(aliceSide.unprotect(PayloadProtector.builder().keyProvider(bobEc).build().protect(message)))
                .isEqualTo(message); // HSM signs (ES256)
    }

    private static void hsmKey(KeyStore hsm, String alias, String type, int size, String certAlg) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance(type, hsm.getProvider());
        g.initialize(size);
        KeyPair kp = g.generateKeyPair();
        hsm.setKeyEntry(alias, kp.getPrivate(), null, new Certificate[] {selfSigned(alias, kp, hsm, certAlg)});
    }

    private static X509Certificate selfSigned(String cn, KeyPair kp, KeyStore hsm, String alg) throws Exception {
        Instant now = Instant.now();
        return new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(new X500Name("CN=" + cn),
                BigInteger.ONE, Date.from(now.minus(1, ChronoUnit.DAYS)), Date.from(now.plus(365, ChronoUnit.DAYS)),
                new X500Name("CN=" + cn), kp.getPublic())
                .build(new JcaContentSignerBuilder(alg).setProvider(hsm.getProvider()).build(kp.getPrivate())));
    }
}

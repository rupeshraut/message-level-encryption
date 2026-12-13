package io.mle.core.key;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import io.mle.core.MleException;
import io.mle.core.PayloadProtector;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class KeyProvidersTest {

    @TempDir
    Path dir;

    @Test
    void jwksFilesRoundTrip() throws Exception {
        RSAKey sig = new RSAKeyGenerator(2048).keyID("s1").keyUse(KeyUse.SIGNATURE).generate();
        RSAKey enc = new RSAKeyGenerator(2048).keyID("e1").keyUse(KeyUse.ENCRYPTION).generate();
        Path own = dir.resolve("own.jwks.json");
        Path peer = dir.resolve("peer.jwks.json");
        Files.writeString(own, new JWKSet(List.of(sig, enc)).toString(false));
        Files.writeString(peer, new JWKSet(List.of(sig, enc)).toPublicJWKSet().toString());

        PayloadProtector p = PayloadProtector.builder().keyProvider(KeyProviders.fromJwksFiles(own, peer)).build();

        assertThat(p.unprotect(p.protect("hi".getBytes(UTF_8)))).isEqualTo("hi".getBytes(UTF_8));
    }

    @Test
    void peerKeysAreStrippedToPublic() throws Exception {
        RSAKey enc = new RSAKeyGenerator(2048).keyID("e1").keyUse(KeyUse.ENCRYPTION).generate();
        JwkSetKeyProvider provider = JwkSetKeyProvider.builder()
                .ownKeys(new JWKSet())
                .peerKeys(new JWKSet(enc))
                .build();

        assertThat(provider.encryptionKey().isPrivate()).isFalse();
    }

    @Test
    void rotationKeepsOldDecryptionKeyByKid() throws Exception {
        RSAKey oldEnc = new RSAKeyGenerator(2048).keyID("enc-2025").keyUse(KeyUse.ENCRYPTION).generate();
        RSAKey newEnc = new RSAKeyGenerator(2048).keyID("enc-2026").keyUse(KeyUse.ENCRYPTION).generate();
        JwkSetKeyProvider receiver = JwkSetKeyProvider.builder()
                .ownKeys(new JWKSet(List.of(oldEnc, newEnc)))
                .peerKeys(new JWKSet())
                .build();

        JWEHeader oldHeader = new JWEHeader.Builder(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM).keyID("enc-2025").build();
        assertThat(receiver.decryptionKey(oldHeader).getKeyID()).isEqualTo("enc-2025");
    }

    @Test
    void ambiguousKeysWithoutKidAreRejected() throws Exception {
        RSAKey a = new RSAKeyGenerator(2048).keyID("a").generate();
        RSAKey b = new RSAKeyGenerator(2048).keyID("b").generate();
        JwkSetKeyProvider provider = JwkSetKeyProvider.builder()
                .ownKeys(new JWKSet(List.of(a, b)))
                .peerKeys(new JWKSet())
                .build();

        assertThatThrownBy(provider::signingKey)
                .isInstanceOf(MleException.class)
                .hasMessageContaining("found 2");
    }

    @Test
    void wrongKeyUseIsRejected() throws Exception {
        RSAKey sig = new RSAKeyGenerator(2048).keyID("s1").keyUse(KeyUse.SIGNATURE).generate();
        JwkSetKeyProvider provider = JwkSetKeyProvider.builder()
                .ownKeys(new JWKSet(sig))
                .peerKeys(new JWKSet(sig))
                .encryptionKeyId("s1")
                .build();

        assertThatThrownBy(provider::encryptionKey).isInstanceOf(MleException.class).hasMessageContaining("use");
    }

    @Test
    void pkcs12KeyStoreRoundTrip() throws Exception {
        Path p12 = dir.resolve("own.p12");
        Path trust = dir.resolve("peer.p12");
        char[] pw = "changeit".toCharArray();
        for (String alias : List.of("mle-sig", "mle-enc")) {
            keytool("-genkeypair", "-alias", alias, "-keyalg", "RSA", "-keysize", "2048", "-dname", "CN=" + alias,
                    "-validity", "2", "-storetype", "PKCS12", "-keystore", p12.toString(), "-storepass", "changeit");
            Path cert = dir.resolve(alias + ".cer");
            keytool("-exportcert", "-alias", alias, "-keystore", p12.toString(), "-storepass", "changeit",
                    "-file", cert.toString());
            keytool("-importcert", "-noprompt", "-alias", alias, "-file", cert.toString(), "-storetype", "PKCS12",
                    "-keystore", trust.toString(), "-storepass", "changeit");
        }
        KeyStore own;
        KeyStore peer;
        try (InputStream in = Files.newInputStream(p12); InputStream tin = Files.newInputStream(trust)) {
            own = KeyProviders.loadKeyStore(in, "PKCS12", pw);
            peer = KeyProviders.loadKeyStore(tin, "PKCS12", pw);
        }

        KeyProvider keys = KeyProviders.fromKeyStore(own, pw, peer, "mle-sig", "mle-enc");
        PayloadProtector p = PayloadProtector.builder().keyProvider(keys).build();

        assertThat(p.unprotectWithHeaders(p.protect("hi".getBytes(UTF_8))).signerKeyId()).isEqualTo("mle-sig");
    }

    private static void keytool(String... args) throws Exception {
        String keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        List<String> cmd = new java.util.ArrayList<>(List.of(keytool));
        cmd.addAll(List.of(args));
        Process proc = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String out = new String(proc.getInputStream().readAllBytes(), UTF_8);
        assertThat(proc.waitFor(60, TimeUnit.SECONDS)).isTrue();
        assertThat(proc.exitValue()).as(out).isZero();
    }
}

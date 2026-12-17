package io.mle.spring;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import io.mle.core.InboundPolicy;
import io.mle.core.MleSwitch;
import io.mle.core.PayloadProtector;
import io.mle.core.ProtectionMode;
import io.mle.core.key.KeyProvider;
import io.mle.core.key.KeyProviders;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

class MleAutoConfigurationTest {

    @TempDir
    static Path dir;

    static String ownJwks;
    static String peerJwks;

    private final ApplicationContextRunner runner =
            new ApplicationContextRunner().withConfiguration(AutoConfigurations.of(MleAutoConfiguration.class));

    @BeforeAll
    static void writeKeys() throws Exception {
        RSAKey sig = new RSAKeyGenerator(2048).keyID("app-sig").keyUse(KeyUse.SIGNATURE).generate();
        RSAKey enc = new RSAKeyGenerator(2048).keyID("app-enc").keyUse(KeyUse.ENCRYPTION).generate();
        Path own = dir.resolve("own.jwks.json");
        Path peer = dir.resolve("peer.jwks.json");
        Files.writeString(own, new JWKSet(List.<JWK>of(sig, enc)).toString(false));
        Files.writeString(peer, new JWKSet(List.<JWK>of(sig, enc)).toPublicJWKSet().toString());
        ownJwks = "mle.keys.own-jwks=" + own.toUri();
        peerJwks = "mle.keys.peer-jwks=" + peer.toUri();
    }

    @Test
    void noKeysMeansNoProtector() {
        runner.run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).doesNotHaveBean(PayloadProtector.class);
            assertThat(ctx).hasSingleBean(MleSwitch.class);
        });
    }

    @Test
    void jwksPropertiesBuildAWorkingProtector() {
        runner.withPropertyValues(ownJwks, peerJwks).run(ctx -> {
            PayloadProtector p = ctx.getBean(PayloadProtector.class);
            assertThat(p.isEnabled()).isTrue();
            assertThat(p.mode()).isEqualTo(ProtectionMode.SIGN_THEN_ENCRYPT);
            byte[] msg = "hello".getBytes(UTF_8);
            assertThat(p.unprotect(p.protect(msg))).isEqualTo(msg);
        });
    }

    @Test
    void propertiesAreApplied() {
        runner.withPropertyValues(ownJwks, peerJwks,
                        "mle.enabled=false",
                        "mle.mode=encrypt-only",
                        "mle.inbound-policy=optional",
                        "mle.jwe-algorithm=RSA-OAEP-512",
                        "mle.keys.signing-key-id=app-sig",
                        "mle.keys.encryption-key-id=app-enc")
                .run(ctx -> {
                    PayloadProtector p = ctx.getBean(PayloadProtector.class);
                    assertThat(p.isEnabled()).isFalse();
                    assertThat(p.mode()).isEqualTo(ProtectionMode.ENCRYPT_ONLY);
                    assertThat(p.inboundPolicy()).isEqualTo(InboundPolicy.OPTIONAL);
                    String jwe = p.protect("x".getBytes(UTF_8));
                    assertThat(JWEObject.parse(jwe).getHeader().getAlgorithm()).isEqualTo(JWEAlgorithm.RSA_OAEP_512);
                });
    }

    @Test
    void duplicateDetectionUsesAppReplayCache() {
        java.util.Set<String> seen = java.util.concurrent.ConcurrentHashMap.newKeySet();
        runner.withPropertyValues(ownJwks, peerJwks, "mle.replay.detect-duplicates=true", "mle.replay.max-age=2m")
                .withBean(io.mle.core.ReplayCache.class, () -> (id, exp) -> seen.add(id))
                .run(ctx -> {
                    PayloadProtector p = ctx.getBean(PayloadProtector.class);
                    String jose = p.protect("x".getBytes(UTF_8));
                    p.unprotect(jose);
                    assertThat(seen).hasSize(1);
                    org.assertj.core.api.Assertions.assertThatThrownBy(() -> p.unprotect(jose))
                            .isInstanceOf(io.mle.core.MleException.class)
                            .hasMessageContaining("already received");
                });
    }

    @Test
    void switchBeanTogglesAtRuntime() {
        runner.withPropertyValues(ownJwks, peerJwks).run(ctx -> {
            PayloadProtector p = ctx.getBean(PayloadProtector.class);
            ctx.getBean(MleSwitch.class).disable();
            assertThat(p.isEnabled()).isFalse();
        });
    }

    @Test
    void applicationKeyProviderWins() {
        runner.withPropertyValues(ownJwks, peerJwks)
                .withBean(KeyProvider.class, KeyProviders::generateForTesting)
                .run(ctx -> {
                    assertThat(ctx).hasSingleBean(KeyProvider.class);
                    PayloadProtector p = ctx.getBean(PayloadProtector.class);
                    String jose = p.protect("x".getBytes(UTF_8));
                    assertThat(JWEObject.parse(jose).getHeader().getKeyID()).isEqualTo("loopback-enc");
                });
    }

    @Test
    void vaultPropertiesCreateVaultKeyProvider() {
        runner.withPropertyValues("mle.keys.vault.address=http://127.0.0.1:1", "mle.keys.vault.allow-insecure=true",
                        "mle.keys.vault.token=t", "mle.keys.vault.secret-path=mle/app",
                        "mle.keys.vault.refresh-interval=1m")
                .run(ctx -> {
                    assertThat(ctx).hasSingleBean(io.mle.core.key.vault.VaultKeyProvider.class);
                    assertThat(ctx).hasSingleBean(PayloadProtector.class);
                });
    }

    @Test
    void vaultWithoutCredentialsFailsAtStartup() {
        runner.withPropertyValues("mle.keys.vault.address=http://127.0.0.1:1", "mle.keys.vault.allow-insecure=true", "mle.keys.vault.secret-path=mle/app")
                .run(ctx -> assertThat(ctx).hasFailed());
    }

    @Test
    void applicationProtectorWins() {
        PayloadProtector own = PayloadProtector.builder().keyProvider(KeyProviders.generateForTesting()).build();
        runner.withPropertyValues(ownJwks, peerJwks)
                .withBean(PayloadProtector.class, () -> own)
                .run(ctx -> assertThat(ctx.getBean(PayloadProtector.class)).isSameAs(own));
    }
}

package io.mle.spring;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import io.mle.core.PayloadProtector;
import io.mle.core.key.JwkSetKeyProvider;
import io.mle.core.key.KeyProvider;
import io.mle.core.key.hsm.HsmKeyProvider;
import io.mle.core.key.hsm.SoftHsm;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

/** mle.keys.hsm.* against SoftHSM2. Skipped when SoftHSM2 is not installed. */
class MleHsmAutoConfigurationTest {

    @TempDir
    static Path dir;

    private static String library;
    private static RSAKey partnerSig;
    private static RSAKey partnerEnc;
    private static Path peerJwks;
    private static Path ownJwksUnused;

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(MleAutoConfiguration.class));

    @BeforeAll
    static void token() throws Exception {
        library = SoftHsm.library();
        assumeTrue(library != null, "SoftHSM2 is not installed or SOFTHSM2_CONF is not set");
        String config = SoftHsm.initToken(library);
        var p11 = HsmKeyProvider.pkcs11Provider(config);
        SoftHsm.importKey(p11, "orders-sig-t1", "RSA", "digitalSignature");
        SoftHsm.importKey(p11, "orders-enc-t1", "RSA", "keyEncipherment");
        partnerSig = new RSAKeyGenerator(2048).keyID("bank-sig-t1").keyUse(KeyUse.SIGNATURE).generate();
        partnerEnc = new RSAKeyGenerator(2048).keyID("bank-enc-t1").keyUse(KeyUse.ENCRYPTION).generate();
        peerJwks = dir.resolve("peer.jwks.json");
        Files.writeString(peerJwks, new JWKSet(List.<JWK>of(partnerSig, partnerEnc)).toPublicJWKSet().toString());
        ownJwksUnused = dir.resolve("own.jwks.json");
        Files.writeString(ownJwksUnused, new JWKSet(new RSAKeyGenerator(2048).keyID("x").generate()).toString(false));
    }

    @Test
    void hsmKeysWithPartnerJwks() {
        runner.withPropertyValues(
                        "mle.keys.hsm.enabled=true",
                        "mle.keys.hsm.library=" + library,
                        "mle.keys.hsm.pin=" + SoftHsm.PIN,
                        "mle.keys.signing-key-id=orders-sig-t1",
                        "mle.keys.peer-jwks=file:" + peerJwks,
                        // ignored while the HSM is enabled
                        "mle.keys.own-jwks=file:" + ownJwksUnused)
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    HsmKeyProvider keys = (HsmKeyProvider) ctx.getBean(KeyProvider.class);
                    assertThat(keys.ownPublicKeys().getKeys()).extracting(JWK::getKeyID)
                            .containsExactlyInAnyOrder("orders-sig-t1", "orders-enc-t1");

                    PayloadProtector app = ctx.getBean(PayloadProtector.class);
                    PayloadProtector bank = PayloadProtector.builder().keyProvider(JwkSetKeyProvider.builder()
                            .ownKeys(new JWKSet(List.<JWK>of(partnerSig, partnerEnc)))
                            .peerKeys(keys.ownPublicKeys())
                            .build()).build();
                    assertThat(bank.unprotect(app.protect("to bank".getBytes(UTF_8)))).isEqualTo("to bank".getBytes(UTF_8));
                    assertThat(app.unprotect(bank.protect("to orders".getBytes(UTF_8)))).isEqualTo("to orders".getBytes(UTF_8));
                });
    }

    @Test
    void hsmWithoutPartnerKeysFailsWithAClearMessage() {
        runner.withPropertyValues(
                        "mle.keys.hsm.enabled=true",
                        "mle.keys.hsm.library=" + library,
                        "mle.keys.hsm.pin=" + SoftHsm.PIN)
                .run(ctx -> assertThat(ctx).getFailure().rootCause().hasMessageContaining("partner keys"));
    }
}

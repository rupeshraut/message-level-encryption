package io.mle.core.key.hsm;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import io.mle.core.MleException;
import io.mle.core.PayloadProtector;
import io.mle.core.key.JwkSetKeyProvider;
import io.mle.core.key.KeyProvider;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.Provider;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * End to end with keys in SoftHSM2 through SunPKCS11: the application's private keys stay in the
 * token, the partner uses ordinary JWKS keys. Skipped when SoftHSM2 is not installed.
 */
class HsmKeyProviderTest {

    private static String config;
    private static Provider p11;
    private static RSAKey partnerSig;
    private static RSAKey partnerEnc;
    private static ECKey partnerEcSig;
    private static ECKey partnerEcEnc;

    @BeforeAll
    static void token() throws Exception {
        String library = SoftHsm.library();
        assumeTrue(library != null, "SoftHSM2 is not installed or SOFTHSM2_CONF is not set");
        config = SoftHsm.initToken(library);
        p11 = HsmKeyProvider.pkcs11Provider(config);
        SoftHsm.importKey(p11, "app-sig-t1", "RSA", "digitalSignature");
        SoftHsm.importKey(p11, "app-enc-t1", "RSA", "keyEncipherment");
        SoftHsm.importKey(p11, "app-ecsig-t1", "EC", "digitalSignature");
        SoftHsm.importKey(p11, "app-ecenc-t1", "EC", "keyAgreement");
        partnerSig = new RSAKeyGenerator(2048).keyID("partner-sig-t1").keyUse(KeyUse.SIGNATURE).generate();
        partnerEnc = new RSAKeyGenerator(2048).keyID("partner-enc-t1").keyUse(KeyUse.ENCRYPTION).generate();
        partnerEcSig = new ECKeyGenerator(Curve.P_256).keyID("partner-ecsig-t1").keyUse(KeyUse.SIGNATURE).generate();
        partnerEcEnc = new ECKeyGenerator(Curve.P_256).keyID("partner-ecenc-t1").keyUse(KeyUse.ENCRYPTION).generate();
    }

    private static HsmKeyProvider.Builder app() {
        return HsmKeyProvider.builder()
                .provider(p11)
                .pin(SoftHsm.PIN.toCharArray())
                .peerKeys(new JWKSet(List.<JWK>of(partnerSig, partnerEnc, partnerEcSig, partnerEcEnc)).toPublicJWKSet());
    }

    /** The partner holds ordinary software keys and the app's public keys as a JWKS. */
    private static KeyProvider partner(HsmKeyProvider app, String signingKid, String appEncKid) {
        return JwkSetKeyProvider.builder()
                .ownKeys(new JWKSet(List.<JWK>of(partnerSig, partnerEnc, partnerEcSig, partnerEcEnc)))
                .peerKeys(app.ownPublicKeys())
                .signingKeyId(signingKid)
                .encryptionKeyId(appEncKid)
                .build();
    }

    @Test
    void loadsKeysFromTheTokenWithKidsAndUses() {
        HsmKeyProvider keys = app().build();
        JWKSet own = keys.ownPublicKeys();
        assertThat(own.getKeys()).extracting(JWK::getKeyID)
                .contains("app-sig-t1", "app-enc-t1", "app-ecsig-t1", "app-ecenc-t1");
        assertThat(own.getKeyByKeyId("app-sig-t1").getKeyUse()).isEqualTo(KeyUse.SIGNATURE);
        assertThat(own.getKeyByKeyId("app-enc-t1").getKeyUse()).isEqualTo(KeyUse.ENCRYPTION);
        assertThat(own.getKeyByKeyId("app-ecenc-t1").getKeyUse()).isEqualTo(KeyUse.ENCRYPTION);
        assertThat(own.getKeys()).noneMatch(JWK::isPrivate);
    }

    @Test
    void privateKeysAreHandlesThatCannotBeExported() throws Exception {
        HsmKeyProvider keys = app().signingKeyId("app-sig-t1").build();
        PrivateKey pk = ((RSAKey) keys.signingKey()).toPrivateKey();
        assertThat(pk.getEncoded()).isNull();
        assertThat(pk).isNotInstanceOf(java.security.interfaces.RSAPrivateCrtKey.class);
    }

    @Test
    void defaultAlgorithmsRoundTripBothWays() throws Exception {
        HsmKeyProvider appKeys = app().signingKeyId("app-sig-t1").encryptionKeyId("partner-enc-t1").build();
        PayloadProtector app = PayloadProtector.builder().keyProvider(appKeys).build();
        PayloadProtector partner = PayloadProtector.builder()
                .keyProvider(partner(appKeys, "partner-sig-t1", "app-enc-t1")).build();

        // App signs in the HSM (PS256); partner verifies and decrypts in software.
        String outbound = app.protect("{\"order\":1}".getBytes(StandardCharsets.UTF_8));
        JWEObject jwe = JWEObject.parse(outbound);
        assertThat(jwe.getHeader().getAlgorithm()).isEqualTo(JWEAlgorithm.RSA_OAEP_256);
        assertThat(new String(partner.unprotect(outbound), StandardCharsets.UTF_8)).isEqualTo("{\"order\":1}");

        // Partner encrypts to the app's HSM key (RSA-OAEP-256); the HSM does the private-key step.
        String inbound = partner.protect("{\"ack\":1}".getBytes(StandardCharsets.UTF_8));
        assertThat(new String(app.unprotect(inbound), StandardCharsets.UTF_8)).isEqualTo("{\"ack\":1}");
        assertThat(app.unprotectWithHeaders(inbound).signerKeyId()).isEqualTo("partner-sig-t1");
    }

    @Test
    void signatureFromTheHsmIsPs256() throws Exception {
        HsmKeyProvider appKeys = app().signingKeyId("app-sig-t1").encryptionKeyId("partner-enc-t1").build();
        PayloadProtector app = PayloadProtector.builder().keyProvider(appKeys).build();
        String outbound = app.protect("x".getBytes(StandardCharsets.UTF_8));
        JWEObject jwe = JWEObject.parse(outbound);
        jwe.decrypt(new com.nimbusds.jose.crypto.RSADecrypter(partnerEnc));
        JWSObject jws = jwe.getPayload().toJWSObject();
        assertThat(jws.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.PS256);
        assertThat(jws.getHeader().getKeyID()).isEqualTo("app-sig-t1");
        assertThat(jws.verify(new com.nimbusds.jose.crypto.RSASSAVerifier(
                appKeys.ownPublicKeys().getKeyByKeyId("app-sig-t1").toRSAKey()))).isTrue();
    }

    @Test
    void ecKeysSignAndDecryptInTheHsm() {
        HsmKeyProvider appKeys = app().signingKeyId("app-ecsig-t1").encryptionKeyId("partner-ecenc-t1").build();
        PayloadProtector app = PayloadProtector.builder().keyProvider(appKeys).build();
        PayloadProtector partner = PayloadProtector.builder()
                .keyProvider(partner(appKeys, "partner-ecsig-t1", "app-ecenc-t1")).build();

        String outbound = app.protect("ec out".getBytes(StandardCharsets.UTF_8));
        assertThat(new String(partner.unprotect(outbound), StandardCharsets.UTF_8)).isEqualTo("ec out");
        String inbound = partner.protect("ec in".getBytes(StandardCharsets.UTF_8));
        assertThat(new String(app.unprotect(inbound), StandardCharsets.UTF_8)).isEqualTo("ec in");
    }

    @Test
    void nativeOaepModeExplainsThatSunPkcs11HasNoOaep() {
        HsmKeyProvider appKeys = app().signingKeyId("app-sig-t1").encryptionKeyId("partner-enc-t1")
                .oaepMode(HsmKeyProvider.OaepMode.NATIVE).build();
        PayloadProtector app = PayloadProtector.builder().keyProvider(appKeys).build();
        PayloadProtector partner = PayloadProtector.builder()
                .keyProvider(partner(appKeys, "partner-sig-t1", "app-enc-t1")).build();
        String inbound = partner.protect("x".getBytes(StandardCharsets.UTF_8));
        assertThatThrownBy(() -> app.unprotect(inbound))
                .isInstanceOf(MleException.class)
                .hasMessageContaining("oaep-mode is native");
    }

    @Test
    void keyIdsMustExistInTheToken() {
        assertThatThrownBy(() -> app().keyIds("app-sig-t1", "app-sig-t9").build())
                .isInstanceOf(MleException.class)
                .hasMessageContaining("app-sig-t9");
        assertThat(app().keyIds("app-sig-t1").build().ownPublicKeys().getKeys()).hasSize(1);
    }

    @Test
    void refreshPicksUpARotatedKey() throws Exception {
        HsmKeyProvider appKeys = app().build();
        assertThat(appKeys.ownPublicKeys().getKeyByKeyId("app-sig-t2")).isNull();
        SoftHsm.importKey(p11, "app-sig-t2", "RSA", "digitalSignature");
        appKeys.refresh();
        assertThat(appKeys.ownPublicKeys().getKeyByKeyId("app-sig-t2")).isNotNull();
    }

    @Test
    void opensTheTokenFromAPkcs11Configuration() {
        HsmKeyProvider keys = HsmKeyProvider.builder()
                .pkcs11Config(config)
                .pin(SoftHsm.PIN.toCharArray())
                .keyIds("app-sig-t1")
                .peerKeys(new JWKSet(partnerEnc.toPublicJWK()))
                .build();
        assertThat(keys.signingKey().getKeyID()).isEqualTo("app-sig-t1");
    }
}

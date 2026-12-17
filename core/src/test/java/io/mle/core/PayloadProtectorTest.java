package io.mle.core;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.RSAEncrypter;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.OctetSequenceKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import io.mle.core.MleException.Reason;
import io.mle.core.key.JwkSetKeyProvider;
import io.mle.core.key.KeyProvider;
import io.mle.core.key.KeyProviders;
import io.mle.core.key.KeyProviders.TestParties;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class PayloadProtectorTest {

    private static final byte[] MESSAGE = "{\"amount\":100,\"currency\":\"EUR\"}".getBytes(UTF_8);

    private static TestParties parties;

    @BeforeAll
    static void keys() {
        parties = KeyProviders.generateTestParties();
    }

    private static PayloadProtector alice(ProtectionMode mode) {
        return PayloadProtector.builder().keyProvider(parties.alice()).mode(mode).build();
    }

    private static PayloadProtector bob(ProtectionMode mode) {
        return PayloadProtector.builder().keyProvider(parties.bob()).mode(mode).build();
    }

    @Nested
    class RoundTrip {

        @ParameterizedTest
        @EnumSource(ProtectionMode.class)
        void aliceToBobInEveryMode(ProtectionMode mode) {
            String jose = alice(mode).protect(MESSAGE);

            assertThat(PayloadProtector.looksLikeJose(jose)).isTrue();
            assertThat(bob(mode).unprotect(jose)).isEqualTo(MESSAGE);
        }

        @Test
        void signThenEncryptProducesNestedJweWithDefaultAlgorithms() throws Exception {
            String jose = alice(ProtectionMode.SIGN_THEN_ENCRYPT).protect(MESSAGE);

            JWEHeader header = JWEObject.parse(jose).getHeader();
            assertThat(header.getAlgorithm()).isEqualTo(JWEAlgorithm.RSA_OAEP_256);
            assertThat(header.getEncryptionMethod()).isEqualTo(EncryptionMethod.A256GCM);
            assertThat(header.getKeyID()).isEqualTo("bob-enc");
            assertThat(header.getContentType()).isEqualTo("JOSE");
            assertThat(jose).doesNotContain(Base64URL.encode(MESSAGE).toString());
        }

        @Test
        void resultCarriesCustomHeadersAndSigner() {
            Map<String, Object> headers = Map.of("x-correlation-id", "abc-123", "x-tenant", "eu");
            String jose = alice(ProtectionMode.SIGN_THEN_ENCRYPT).protect(MESSAGE, headers);

            UnprotectedPayload result = bob(ProtectionMode.SIGN_THEN_ENCRYPT).unprotectWithHeaders(jose);

            assertThat(result.payload()).isEqualTo(MESSAGE);
            assertThat(result.headers()).containsAllEntriesOf(headers);
            assertThat(result.signerKeyId()).isEqualTo("alice-sig");
            assertThat(result.signed()).isTrue();
            assertThat(result.encrypted()).isTrue();
        }

        @Test
        void emptyPayloadRoundTrips() {
            String jose = alice(ProtectionMode.SIGN_THEN_ENCRYPT).protect(new byte[0]);
            assertThat(bob(ProtectionMode.SIGN_THEN_ENCRYPT).unprotect(jose)).isEmpty();
        }

        @Test
        void binaryPayloadRoundTrips() {
            byte[] binary = new byte[4096];
            new java.util.Random(42).nextBytes(binary);
            String jose = alice(ProtectionMode.SIGN_THEN_ENCRYPT).protect(binary);
            assertThat(bob(ProtectionMode.SIGN_THEN_ENCRYPT).unprotect(jose)).isEqualTo(binary);
        }

        @Test
        void ellipticCurveKeys() throws Exception {
            ECKey sig = new ECKeyGenerator(Curve.P_256).keyID("ec-sig").keyUse(KeyUse.SIGNATURE).generate();
            ECKey enc = new ECKeyGenerator(Curve.P_384).keyID("ec-enc").keyUse(KeyUse.ENCRYPTION).generate();
            PayloadProtector loopback = PayloadProtector.builder().keyProvider(loopback(sig, enc)).build();

            String jose = loopback.protect(MESSAGE);

            assertThat(JWEObject.parse(jose).getHeader().getAlgorithm()).isEqualTo(JWEAlgorithm.ECDH_ES_A256KW);
            assertThat(loopback.unprotect(jose)).isEqualTo(MESSAGE);
        }

        @Test
        void sharedSecretKeys() throws Exception {
            OctetSequenceKey sig = new OctetSequenceKeyGenerator(256).keyID("hmac").keyUse(KeyUse.SIGNATURE).generate();
            OctetSequenceKey enc = new OctetSequenceKeyGenerator(256).keyID("aes").keyUse(KeyUse.ENCRYPTION).generate();
            PayloadProtector loopback = PayloadProtector.builder().keyProvider(loopback(sig, enc))
                    .allowedJwsAlgorithms(Set.of(JWSAlgorithm.HS256))
                    .allowedJweAlgorithms(Set.of(JWEAlgorithm.A256KW))
                    .build();

            String jose = loopback.protect(MESSAGE);

            assertThat(JWEObject.parse(jose).getHeader().getAlgorithm()).isEqualTo(JWEAlgorithm.A256KW);
            assertThat(loopback.unprotect(jose)).isEqualTo(MESSAGE);
        }

        @Test
        void sharedSecretAlgorithmsAreRejectedByDefault() throws Exception {
            OctetSequenceKey sig = new OctetSequenceKeyGenerator(256).keyID("hmac").keyUse(KeyUse.SIGNATURE).generate();
            OctetSequenceKey enc = new OctetSequenceKeyGenerator(256).keyID("aes").keyUse(KeyUse.ENCRYPTION).generate();
            PayloadProtector loopback = PayloadProtector.builder().keyProvider(loopback(sig, enc)).build();

            assertThatThrownBy(() -> loopback.unprotect(loopback.protect(MESSAGE)))
                    .isInstanceOf(MleException.class)
                    .extracting(e -> ((MleException) e).reason()).isEqualTo(MleException.Reason.ALGORITHM_NOT_ALLOWED);
        }

        @Test
        void directEncryptionWithSharedKey() throws Exception {
            OctetSequenceKey sig = new OctetSequenceKeyGenerator(256).keyID("hmac").keyUse(KeyUse.SIGNATURE).generate();
            OctetSequenceKey enc = new OctetSequenceKeyGenerator(256).keyID("cek").keyUse(KeyUse.ENCRYPTION).generate();
            PayloadProtector loopback = PayloadProtector.builder()
                    .keyProvider(loopback(sig, enc))
                    .jweAlgorithm(JWEAlgorithm.DIR)
                    .allowedJwsAlgorithms(Set.of(JWSAlgorithm.HS256))
                    .allowedJweAlgorithms(Set.of(JWEAlgorithm.DIR))
                    .build();

            assertThat(loopback.unprotect(loopback.protect(MESSAGE))).isEqualTo(MESSAGE);
        }

        @Test
        void explicitAlgorithmsAreUsed() throws Exception {
            PayloadProtector sender = PayloadProtector.builder()
                    .keyProvider(parties.alice())
                    .mode(ProtectionMode.SIGN_ONLY)
                    .jwsAlgorithm(JWSAlgorithm.RS512)
                    .build();

            String jws = sender.protect(MESSAGE);

            assertThat(JWSObject.parse(jws).getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS512);
            assertThat(bob(ProtectionMode.SIGN_ONLY).unprotect(jws)).isEqualTo(MESSAGE);
        }
    }

    @Nested
    class Rejection {

        @Test
        void tamperedCiphertextFailsDecryption() {
            String jose = alice(ProtectionMode.SIGN_THEN_ENCRYPT).protect(MESSAGE);
            String[] parts = jose.split("\\.");
            char[] ct = parts[3].toCharArray();
            ct[5] = ct[5] == 'A' ? 'B' : 'A';
            parts[3] = new String(ct);

            assertReason(() -> bob(ProtectionMode.SIGN_THEN_ENCRYPT).unprotect(String.join(".", parts)),
                    Reason.DECRYPTION_FAILED);
        }

        @Test
        void tamperedJwsPayloadFailsVerification() {
            String jws = alice(ProtectionMode.SIGN_ONLY).protect(MESSAGE);
            String[] parts = jws.split("\\.");
            parts[1] = Base64URL.encode("{\"amount\":1000000}").toString();

            assertReason(() -> bob(ProtectionMode.SIGN_ONLY).unprotect(String.join(".", parts)),
                    Reason.SIGNATURE_INVALID);
        }

        @Test
        void messageForSomeoneElseCannotBeDecrypted() {
            // Same kids ("bob-enc"), different key material: the kid matches but decryption fails.
            TestParties others = KeyProviders.generateTestParties();
            String jose = PayloadProtector.builder().keyProvider(others.alice()).build().protect(MESSAGE);

            assertReason(() -> bob(ProtectionMode.SIGN_THEN_ENCRYPT).unprotect(jose), Reason.DECRYPTION_FAILED);
        }

        @Test
        void unknownRecipientKidIsKeyNotFound() throws Exception {
            RSAKey stranger = new RSAKeyGenerator(2048).keyID("carol-enc").keyUse(KeyUse.ENCRYPTION).generate();
            KeyProvider toCarol = JwkSetKeyProvider.builder()
                    .ownKeys(new JWKSet(List.<JWK>of(parties.alice().signingKey())))
                    .peerKeys(new JWKSet(stranger.toPublicJWK()))
                    .build();
            String jose = PayloadProtector.builder().keyProvider(toCarol).build().protect(MESSAGE);

            assertReason(() -> bob(ProtectionMode.SIGN_THEN_ENCRYPT).unprotect(jose), Reason.KEY_NOT_FOUND);
        }

        @Test
        void forgedSignatureWithStolenKidIsRejected() throws Exception {
            RSAKey forgedSig = new RSAKeyGenerator(2048).keyID("alice-sig").keyUse(KeyUse.SIGNATURE).generate();
            KeyProvider mallory = JwkSetKeyProvider.builder()
                    .ownKeys(new JWKSet(forgedSig))
                    .peerKeys(new JWKSet(parties.alice().encryptionKey()))
                    .build();
            String jose = PayloadProtector.builder().keyProvider(mallory).build().protect(MESSAGE);

            assertReason(() -> bob(ProtectionMode.SIGN_THEN_ENCRYPT).unprotect(jose), Reason.SIGNATURE_INVALID);
        }

        @Test
        void downgradeToSignOnlyIsRejected() {
            String jws = alice(ProtectionMode.SIGN_ONLY).protect(MESSAGE);
            assertReason(() -> bob(ProtectionMode.SIGN_THEN_ENCRYPT).unprotect(jws), Reason.MALFORMED);
        }

        @Test
        void encryptOnlyIsNotAcceptedWhereSignatureIsRequired() {
            String jwe = alice(ProtectionMode.ENCRYPT_ONLY).protect(MESSAGE);
            assertReason(() -> bob(ProtectionMode.SIGN_THEN_ENCRYPT).unprotect(jwe), Reason.MALFORMED);
        }

        @Test
        void unsecuredJwsIsRejected() {
            String none = Base64URL.encode("{\"alg\":\"none\"}") + "." + Base64URL.encode(MESSAGE) + ".";
            assertThatThrownBy(() -> bob(ProtectionMode.SIGN_ONLY).unprotect(none))
                    .isInstanceOf(MleException.class)
                    .extracting(e -> ((MleException) e).reason())
                    .isIn(Reason.MALFORMED, Reason.ALGORITHM_NOT_ALLOWED);
        }

        @Test
        void jwsAlgorithmOutsideAllowListIsRejected() {
            String jws = PayloadProtector.builder()
                    .keyProvider(parties.alice())
                    .mode(ProtectionMode.SIGN_ONLY)
                    .jwsAlgorithm(JWSAlgorithm.RS256)
                    .build()
                    .protect(MESSAGE);
            PayloadProtector strictBob = PayloadProtector.builder()
                    .keyProvider(parties.bob())
                    .mode(ProtectionMode.SIGN_ONLY)
                    .allowedJwsAlgorithms(Set.of(JWSAlgorithm.PS256))
                    .build();

            assertReason(() -> strictBob.unprotect(jws), Reason.ALGORITHM_NOT_ALLOWED);
        }

        @Test
        @SuppressWarnings("deprecation")
        void rsa15KeyManagementIsRejectedByDefault() throws Exception {
            JWEObject jwe = new JWEObject(
                    new JWEHeader.Builder(JWEAlgorithm.RSA1_5, EncryptionMethod.A128CBC_HS256).keyID("bob-enc").build(),
                    new Payload(MESSAGE));
            jwe.encrypt(new RSAEncrypter((RSAKey) parties.alice().encryptionKey()));

            assertReason(() -> bob(ProtectionMode.ENCRYPT_ONLY).unprotect(jwe.serialize()), Reason.ALGORITHM_NOT_ALLOWED);
        }

        @Test
        void garbageIsMalformed() {
            assertReason(() -> bob(ProtectionMode.SIGN_THEN_ENCRYPT).unprotect("not a jwe"), Reason.MALFORMED);
            assertReason(() -> bob(ProtectionMode.SIGN_THEN_ENCRYPT).unprotect("a.b.c.d.e"), Reason.MALFORMED);
            assertReason(() -> bob(ProtectionMode.SIGN_THEN_ENCRYPT).unprotect("  "), Reason.MALFORMED);
        }

        @Test
        void registeredHeaderNamesCannotBeOverridden() {
            assertThatThrownBy(() -> alice(ProtectionMode.SIGN_THEN_ENCRYPT).protect(MESSAGE, Map.of("alg", "none")))
                    .isInstanceOf(IllegalArgumentException.class);
        }
    }

    @Nested
    class Switches {

        @Test
        void enabledByDefault() {
            assertThat(alice(ProtectionMode.SIGN_THEN_ENCRYPT).isEnabled()).isTrue();
        }

        @Test
        void fixedDisable() {
            PayloadProtector p = PayloadProtector.builder().keyProvider(parties.alice()).enabled(false).build();
            assertThat(p.isEnabled()).isFalse();
        }

        @Test
        void runtimeToggle() {
            MleSwitch toggle = new MleSwitch(false);
            PayloadProtector p = PayloadProtector.builder().keyProvider(parties.alice()).enabledWhen(toggle).build();

            assertThat(p.isEnabled()).isFalse();
            toggle.enable();
            assertThat(p.isEnabled()).isTrue();
            toggle.disable();
            assertThat(p.isEnabled()).isFalse();
        }

        @Test
        void requiredInboundPolicyRejectsPlaintext() {
            assertReason(() -> bob(ProtectionMode.SIGN_THEN_ENCRYPT).acceptInbound("{\"plain\":true}"),
                    Reason.UNPROTECTED_PAYLOAD);
        }

        @Test
        void optionalInboundPolicyPassesPlaintextThroughButStillChecksJose() {
            PayloadProtector lenientBob = PayloadProtector.builder()
                    .keyProvider(parties.bob())
                    .inboundPolicy(InboundPolicy.OPTIONAL)
                    .build();

            UnprotectedPayload plain = lenientBob.acceptInbound("{\"plain\":true}");
            assertThat(plain.payload()).isEqualTo("{\"plain\":true}".getBytes(UTF_8));
            assertThat(plain.signed()).isFalse();
            assertThat(plain.encrypted()).isFalse();

            String jose = alice(ProtectionMode.SIGN_THEN_ENCRYPT).protect(MESSAGE);
            assertThat(lenientBob.acceptInbound(jose).payload()).isEqualTo(MESSAGE);
        }

        @Test
        void looksLikeJose() {
            assertThat(PayloadProtector.looksLikeJose(alice(ProtectionMode.SIGN_ONLY).protect(MESSAGE))).isTrue();
            assertThat(PayloadProtector.looksLikeJose(alice(ProtectionMode.ENCRYPT_ONLY).protect(MESSAGE))).isTrue();
            assertThat(PayloadProtector.looksLikeJose("{\"a\":1}")).isFalse();
            assertThat(PayloadProtector.looksLikeJose("hello.world.again")).isFalse();
            assertThat(PayloadProtector.looksLikeJose(null)).isFalse();
        }
    }

    private static KeyProvider loopback(JWK sig, JWK enc) {
        JWKSet set = new JWKSet(List.of(sig, enc));
        return JwkSetKeyProvider.builder().ownKeys(set).peerKeys(set).build();
    }

    private static void assertReason(org.assertj.core.api.ThrowableAssert.ThrowingCallable call, Reason reason) {
        assertThatThrownBy(call)
                .isInstanceOf(MleException.class)
                .extracting(e -> ((MleException) e).reason())
                .isEqualTo(reason);
    }
}

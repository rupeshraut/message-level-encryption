package io.mle.core;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import io.mle.core.MleException.Reason;
import io.mle.core.key.KeyProviders;
import io.mle.core.key.KeyProviders.TestParties;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class ReplayProtectionTest {

    private static final byte[] MESSAGE = "pay 100".getBytes(UTF_8);
    private static TestParties parties;

    private final MutableClock clock = new MutableClock();

    @BeforeAll
    static void keys() {
        parties = KeyProviders.generateTestParties();
    }

    private PayloadProtector sender(ProtectionMode mode) {
        return PayloadProtector.builder().keyProvider(parties.alice()).mode(mode).clock(clock).build();
    }

    private PayloadProtector receiver(ProtectionMode mode, ReplayCache cache) {
        return PayloadProtector.builder().keyProvider(parties.bob()).mode(mode).clock(clock)
                .replayCache(cache).build();
    }

    @ParameterizedTest
    @EnumSource(ProtectionMode.class)
    void freshMessageIsAcceptedAndCarriesIatAndJti(ProtectionMode mode) {
        UnprotectedPayload result = receiver(mode, null).unprotectWithHeaders(sender(mode).protect(MESSAGE));

        assertThat(result.headers().get("iat")).isEqualTo(clock.instant().getEpochSecond());
        assertThat(result.headers().get("jti")).asString().hasSize(36);
    }

    @ParameterizedTest
    @EnumSource(ProtectionMode.class)
    void staleMessageIsRejected(ProtectionMode mode) {
        String jose = sender(mode).protect(MESSAGE);
        clock.advance(Duration.ofMinutes(6).plusSeconds(1)); // 5 min age + 60 s skew

        assertReason(() -> receiver(mode, null).unprotect(jose), Reason.EXPIRED);
    }

    @Test
    void messageWithinSkewIsAccepted() {
        String jose = sender(ProtectionMode.SIGN_THEN_ENCRYPT).protect(MESSAGE);
        clock.advance(Duration.ofMinutes(5).plusSeconds(30));

        assertThat(receiver(ProtectionMode.SIGN_THEN_ENCRYPT, null).unprotect(jose)).isEqualTo(MESSAGE);
    }

    @Test
    void futureMessageIsRejected() {
        String jose = sender(ProtectionMode.SIGN_THEN_ENCRYPT).protect(MESSAGE);
        clock.advance(Duration.ofMinutes(-2));

        assertReason(() -> receiver(ProtectionMode.SIGN_THEN_ENCRYPT, null).unprotect(jose), Reason.EXPIRED);
    }

    @Test
    void messageWithoutTimestampIsRejected() throws Exception {
        JWSObject jws = new JWSObject(new JWSHeader.Builder(JWSAlgorithm.PS256).keyID("alice-sig").build(),
                new Payload(MESSAGE));
        jws.sign(new RSASSASigner((RSAKey) parties.alice().signingKey()));

        assertReason(() -> receiver(ProtectionMode.SIGN_ONLY, null).unprotect(jws.serialize()), Reason.EXPIRED);
    }

    @Test
    void timestampCheckCanBeTurnedOff() {
        String jose = sender(ProtectionMode.SIGN_THEN_ENCRYPT).protect(MESSAGE);
        clock.advance(Duration.ofDays(30));
        PayloadProtector lenient = PayloadProtector.builder().keyProvider(parties.bob()).clock(clock)
                .maxMessageAge(null).build();

        assertThat(lenient.unprotect(jose)).isEqualTo(MESSAGE);
    }

    @Test
    void replayIsRejectedWithCache() {
        String jose = sender(ProtectionMode.SIGN_THEN_ENCRYPT).protect(MESSAGE);
        PayloadProtector bob = receiver(ProtectionMode.SIGN_THEN_ENCRYPT, new InMemoryReplayCache(clock, 1000));

        assertThat(bob.unprotect(jose)).isEqualTo(MESSAGE);
        assertReason(() -> bob.unprotect(jose), Reason.REPLAYED);
        assertThat(bob.unprotect(sender(ProtectionMode.SIGN_THEN_ENCRYPT).protect(MESSAGE))).isEqualTo(MESSAGE);
    }

    @Test
    void tamperedMessageDoesNotPoisonReplayCache() {
        String jose = sender(ProtectionMode.SIGN_ONLY).protect(MESSAGE);
        String[] parts = jose.split("\\.");
        String forged = parts[0] + "." + com.nimbusds.jose.util.Base64URL.encode("pay 1000") + "." + parts[2];
        PayloadProtector bob = receiver(ProtectionMode.SIGN_ONLY, new InMemoryReplayCache(clock, 1000));

        assertReason(() -> bob.unprotect(forged), Reason.SIGNATURE_INVALID);
        assertThat(bob.unprotect(jose)).isEqualTo(MESSAGE);
    }

    @Test
    void replayCacheForgetsExpiredIds() {
        InMemoryReplayCache cache = new InMemoryReplayCache(clock, 1000);
        Instant exp = clock.instant().plusSeconds(10);
        assertThat(cache.markIfFirstSeen("a", exp)).isTrue();
        assertThat(cache.markIfFirstSeen("a", exp)).isFalse();
        clock.advance(Duration.ofSeconds(11));
        assertThat(cache.markIfFirstSeen("a", clock.instant().plusSeconds(10))).isTrue();
    }

    @Test
    void fullReplayCacheFailsClosed() {
        InMemoryReplayCache cache = new InMemoryReplayCache(clock, 2);
        Instant exp = clock.instant().plusSeconds(60);
        assertThat(cache.markIfFirstSeen("a", exp)).isTrue();
        assertThat(cache.markIfFirstSeen("b", exp)).isTrue();
        assertThat(cache.markIfFirstSeen("c", exp)).isFalse();
    }

    @Test
    void replayFieldsCannotBeSetByCaller() {
        assertThatThrownBy(() -> sender(ProtectionMode.SIGN_ONLY).protect(MESSAGE, Map.of("iat", 1)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> sender(ProtectionMode.SIGN_ONLY).protect(MESSAGE, Map.of("jti", "x")))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void replayCacheWithoutAgeKeepsIdsForTheRetentionPeriod() {
        PayloadProtector bob = PayloadProtector.builder().keyProvider(parties.bob())
                .maxMessageAge(Duration.ZERO).replayCache(new InMemoryReplayCache()).build();
        String jose = PayloadProtector.builder().keyProvider(parties.alice()).build().protect("x".getBytes());
        bob.unprotect(jose);
        assertThatThrownBy(() -> bob.unprotect(jose)).isInstanceOf(MleException.class)
                .extracting("reason").isEqualTo(MleException.Reason.REPLAYED);
    }

    private static void assertReason(org.assertj.core.api.ThrowableAssert.ThrowingCallable call, Reason reason) {
        assertThatThrownBy(call).isInstanceOf(MleException.class)
                .extracting(e -> ((MleException) e).reason()).isEqualTo(reason);
    }

    static final class MutableClock extends Clock {
        private Instant now = Instant.parse("2026-12-12T12:00:00Z");

        void advance(Duration d) {
            now = now.plus(d);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}

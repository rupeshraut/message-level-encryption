package io.mle.core;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.mle.core.MleException.Reason;
import io.mle.core.key.KeyProvider;
import io.mle.core.key.KeyProviders;
import io.mle.core.route.Destination;
import io.mle.core.route.Route;
import io.mle.core.route.Routes;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Messages are bound to their recipient key (rjkt) and to the Kafka topic / JMS destination (dst). */
class MessageBindingTest {

    static final byte[] MESSAGE = "{\"amount\":100}".getBytes(UTF_8);
    static final Map<String, KeyProvider> NET = KeyProviders.generateTestNetwork("hub", "alpha", "beta");
    static final Destination PAYMENTS = Destination.kafkaTopic("payments.request");
    static final Destination REFUNDS = Destination.kafkaTopic("refunds.request");

    final PayloadProtector hub = PayloadProtector.builder().keyProvider(NET.get("hub")).routes(Routes.builder()
            .route(Route.kafkaTopic("*.request").encryptTo("alpha-enc-t1")).build()).build();
    final PayloadProtector alpha = PayloadProtector.builder().keyProvider(NET.get("alpha")).build();

    @Test
    void forwardedMessageIsRejected() {
        // alpha receives a message the hub signed for alpha, decrypts it, and re-encrypts the same signed
        // JWS to beta. beta trusts the hub, but the signed recipient is alpha's key.
        String toAlpha = hub.protect(PAYMENTS, MESSAGE);
        String innerJws = new String(Jose.decryptToInner(NET.get("alpha"), toAlpha), UTF_8);
        String forwarded = Jose.encryptTo(NET.get("hub").encryptionKey("beta-enc-t1"), innerJws);
        PayloadProtector beta = PayloadProtector.builder().keyProvider(NET.get("beta")).build();

        assertThatThrownBy(() -> beta.unprotectWithHeaders(PAYMENTS, forwarded))
                .isInstanceOf(MleException.class).extracting("reason").isEqualTo(Reason.MISDIRECTED);
        assertThat(alpha.unprotectWithHeaders(PAYMENTS, toAlpha).payload()).isEqualTo(MESSAGE);
    }

    @Test
    void republishedOnAnotherTopicIsRejected() {
        String toPayments = hub.protect(PAYMENTS, MESSAGE);
        assertThatThrownBy(() -> alpha.unprotectWithHeaders(REFUNDS, toPayments))
                .isInstanceOf(MleException.class).extracting("reason").isEqualTo(Reason.MISDIRECTED);
    }

    @Test
    void springKafkaRetryAndDeadLetterTopicsAreAccepted() {
        String toPayments = hub.protect(PAYMENTS, MESSAGE);
        PayloadProtector receiver = PayloadProtector.builder().keyProvider(NET.get("alpha")).build();
        assertThat(receiver.unprotectWithHeaders(Destination.kafkaTopic("payments.request-retry-0"), toPayments).payload())
                .isEqualTo(MESSAGE);
        assertThat(receiver.unprotectWithHeaders(Destination.kafkaTopic("payments.request-dlt"), toPayments).payload())
                .isEqualTo(MESSAGE);
    }

    @Test
    void routeCanTurnDestinationBindingOff() {
        String toPayments = hub.protect(PAYMENTS, MESSAGE);
        PayloadProtector backout = PayloadProtector.builder().keyProvider(NET.get("alpha")).routes(Routes.builder()
                .route(Route.kafkaTopic("refunds.*").bindDestination(false)).build()).build();
        assertThat(backout.unprotectWithHeaders(REFUNDS, toPayments).payload()).isEqualTo(MESSAGE);
    }

    @Test
    void unboundMessagesAreRejectedUnlessBindingIsOptional() {
        String unbound = Jose.legacy(NET.get("hub"), "alpha-enc-t1", MESSAGE);
        assertThatThrownBy(() -> alpha.unprotectWithHeaders(PAYMENTS, unbound))
                .isInstanceOf(MleException.class).extracting("reason").isEqualTo(Reason.MISDIRECTED);
        PayloadProtector lenient = PayloadProtector.builder().keyProvider(NET.get("alpha")).requireBinding(false).build();
        assertThat(lenient.unprotectWithHeaders(PAYMENTS, unbound).payload()).isEqualTo(MESSAGE);
    }

    @Test
    void customHeadersCannotSpoofBindingFields() {
        assertThatThrownBy(() -> hub.protect(PAYMENTS, MESSAGE, Map.of("dst", "KAFKA_TOPIC:x")))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> hub.protect(PAYMENTS, MESSAGE, Map.of("rjkt", "x")))
                .isInstanceOf(IllegalArgumentException.class);
    }
}

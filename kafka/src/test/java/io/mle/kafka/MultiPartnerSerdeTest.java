package io.mle.kafka;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JWEObject;
import io.mle.core.MleException;
import io.mle.core.PayloadProtector;
import io.mle.core.key.KeyProvider;
import io.mle.core.key.KeyProviders;
import io.mle.core.route.Route;
import io.mle.core.route.Routes;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.apache.kafka.common.errors.SerializationException;
import org.apache.kafka.common.header.internals.RecordHeaders;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.apache.kafka.common.serialization.StringSerializer;
import org.junit.jupiter.api.Test;

/** One app on shared Kafka infrastructure, with request/response topics per partner. */
class MultiPartnerSerdeTest {

    static final Map<String, KeyProvider> NET = KeyProviders.generateTestNetwork("hub", "payments", "ledger");

    final PayloadProtector hub = PayloadProtector.builder().keyProvider(NET.get("hub")).routes(Routes.builder()
            .route(Route.kafkaTopic("payments.request").encryptTo("payments-enc-t1"))
            .route(Route.kafkaTopic("payments.response").acceptFrom("payments-sig-*"))
            .route(Route.kafkaTopic("ledger.*").encryptTo("ledger-enc-t1").acceptFrom("ledger-sig-*"))
            .route(Route.kafkaTopic("audit.**").enabled(false).inboundPolicy(io.mle.core.InboundPolicy.OPTIONAL))
            .build()).build();
    final PayloadProtector payments = PayloadProtector.builder().keyProvider(NET.get("payments")).build();
    final PayloadProtector ledger = PayloadProtector.builder().keyProvider(NET.get("ledger")).build();

    final MleSerializer<String> hubOut = new MleSerializer<>(new StringSerializer(), hub);
    final MleDeserializer<String> hubIn = new MleDeserializer<>(new StringDeserializer(), hub);

    @Test
    void requestTopicsAreEncryptedToTheirPartner() throws Exception {
        RecordHeaders h = new RecordHeaders();
        byte[] toPayments = hubOut.serialize("payments.request", h, "pay");
        byte[] toLedger = hubOut.serialize("ledger.request", new RecordHeaders(), "book");

        assertThat(kid(toPayments)).isEqualTo("payments-enc-t1");
        assertThat(kid(toLedger)).isEqualTo("ledger-enc-t1");
        assertThat(new MleDeserializer<>(new StringDeserializer(), payments).deserialize("payments.request", h, toPayments))
                .isEqualTo("pay");
        assertThat(new MleDeserializer<>(new StringDeserializer(), ledger).deserialize("ledger.request", toLedger))
                .isEqualTo("book");
    }

    @Test
    void responseTopicsAcceptOnlyTheirPartner() {
        byte[] fromPayments = new MleSerializer<>(new StringSerializer(), payments).serialize("payments.response", "ok");
        byte[] fromLedger = new MleSerializer<>(new StringSerializer(), ledger).serialize("payments.response", "forged");

        assertThat(hubIn.deserialize("payments.response", fromPayments)).isEqualTo("ok");
        assertThatThrownBy(() -> hubIn.deserialize("payments.response", fromLedger))
                .isInstanceOf(SerializationException.class)
                .cause().isInstanceOf(MleException.class)
                .extracting("reason").isEqualTo(MleException.Reason.SENDER_NOT_ALLOWED);
        // Re-published on the topic that does accept ledger: rejected, it was signed for payments.response.
        assertThatThrownBy(() -> hubIn.deserialize("ledger.response", fromLedger))
                .isInstanceOf(SerializationException.class)
                .cause().isInstanceOf(MleException.class)
                .extracting("reason").isEqualTo(MleException.Reason.MISDIRECTED);
        byte[] ledgerReply = new MleSerializer<>(new StringSerializer(), ledger).serialize("ledger.response", "ok");
        assertThat(hubIn.deserialize("ledger.response", ledgerReply)).isEqualTo("ok");
    }

    @Test
    void switchedOffOptionalTopicGoesInClearAndAcceptsClear() {
        RecordHeaders h = new RecordHeaders();
        byte[] wire = hubOut.serialize("audit.events", h, "clear");
        assertThat(new String(wire, StandardCharsets.UTF_8)).isEqualTo("clear");
        assertThat(h.lastHeader(MleKafkaConfig.HEADER)).isNull();
        assertThat(hubIn.deserialize("audit.events", h, wire)).isEqualTo("clear");
        assertThatThrownBy(() -> hubIn.deserialize("payments.response", h, wire)).isInstanceOf(SerializationException.class);
    }

    private static String kid(byte[] wire) throws Exception {
        return JWEObject.parse(new String(wire, StandardCharsets.US_ASCII)).getHeader().getKeyID();
    }
}

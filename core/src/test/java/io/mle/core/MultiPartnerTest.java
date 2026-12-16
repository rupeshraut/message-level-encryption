package io.mle.core;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JWEObject;
import io.mle.core.MleException.Reason;
import io.mle.core.key.KeyProvider;
import io.mle.core.key.KeyProviders;
import io.mle.core.route.Destination;
import io.mle.core.route.Route;
import io.mle.core.route.Routes;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/** One hub application talking to two partners, each on its own topics, with its own keys. */
class MultiPartnerTest {

    private static final byte[] MESSAGE = "{\"amount\":1}".getBytes(UTF_8);
    private static final Destination PAY_REQ = Destination.kafkaTopic("payments.request");
    private static final Destination PAY_RES = Destination.kafkaTopic("payments.response");
    private static final Destination LEDGER_REQ = Destination.kafkaTopic("ledger.request");
    private static final Destination LEDGER_RES = Destination.kafkaTopic("ledger.response");

    private static Map<String, KeyProvider> net;
    private static PayloadProtector hub;
    private static PayloadProtector payments;
    private static PayloadProtector ledger;

    @BeforeAll
    static void setUp() {
        net = KeyProviders.generateTestNetwork("hub", "payments", "ledger");
        Routes routes = Routes.builder()
                .route(Route.kafkaTopic("payments.request").encryptTo("payments-enc-t1"))
                .route(Route.kafkaTopic("payments.response").acceptFrom("payments-sig-*"))
                .route(Route.kafkaTopic("ledger.request").encryptTo("ledger-enc-t1"))
                .route(Route.kafkaTopic("ledger.response").acceptFrom("ledger-sig-*"))
                .route(Route.kafkaTopic("audit.*").enabled(false))
                .route(Route.path("/api").acceptFrom("**"))
                .build();
        hub = PayloadProtector.builder().keyProvider(net.get("hub")).routes(routes).build();
        payments = PayloadProtector.builder().keyProvider(net.get("payments")).build();
        ledger = PayloadProtector.builder().keyProvider(net.get("ledger")).build();
    }

    @Test
    void eachTopicIsEncryptedToItsPartner() throws Exception {
        String toPayments = hub.protect(PAY_REQ, MESSAGE);
        String toLedger = hub.protect(LEDGER_REQ, MESSAGE);

        assertThat(JWEObject.parse(toPayments).getHeader().getKeyID()).isEqualTo("payments-enc-t1");
        assertThat(JWEObject.parse(toLedger).getHeader().getKeyID()).isEqualTo("ledger-enc-t1");
        assertThat(payments.unprotect(toPayments)).isEqualTo(MESSAGE);
        assertThat(ledger.unprotect(toLedger)).isEqualTo(MESSAGE);
        // and not the other way round
        assertThatThrownBy(() -> ledger.unprotect(toPayments))
                .isInstanceOf(MleException.class).extracting("reason").isEqualTo(Reason.KEY_NOT_FOUND);
    }

    @Test
    void unroutedDestinationWithSeveralPartnersAndNoDefaultFails() {
        assertThatThrownBy(() -> hub.protect(Destination.kafkaTopic("unknown"), MESSAGE))
                .isInstanceOf(MleException.class).extracting("reason").isEqualTo(Reason.KEY_NOT_FOUND);
    }

    @Test
    void inboundAllowListPerTopic() {
        String fromPayments = payments.protect(PAY_RES, MESSAGE);
        String fromLedger = ledger.protect(LEDGER_RES, MESSAGE);
        String ledgerOnPayments = ledger.protect(PAY_RES, MESSAGE);

        UnprotectedPayload ok = hub.unprotectWithHeaders(PAY_RES, fromPayments);
        assertThat(ok.signerKeyId()).isEqualTo("payments-sig-t1");
        assertThat(hub.unprotectWithHeaders(LEDGER_RES, fromLedger).payload()).isEqualTo(MESSAGE);

        assertThatThrownBy(() -> hub.unprotectWithHeaders(PAY_RES, ledgerOnPayments))
                .isInstanceOf(MleException.class).extracting("reason").isEqualTo(Reason.SENDER_NOT_ALLOWED);
        // deny by default: once senders are allow-listed, an unrouted topic accepts no one
        assertThatThrownBy(() -> hub.unprotectWithHeaders(Destination.kafkaTopic("misc"),
                ledger.protect(Destination.kafkaTopic("misc"), MESSAGE)))
                .isInstanceOf(MleException.class).extracting("reason").isEqualTo(Reason.SENDER_NOT_ALLOWED);
        // and so does a route without an accept-from list
        assertThatThrownBy(() -> hub.unprotectWithHeaders(PAY_REQ, payments.protect(PAY_REQ, MESSAGE)))
                .isInstanceOf(MleException.class).extracting("reason").isEqualTo(Reason.SENDER_NOT_ALLOWED);
        // unless the protector opts out
        PayloadProtector lenient = PayloadProtector.builder().keyProvider(net.get("hub"))
                .routes(hub.routes()).strictRoutes(false).build();
        assertThat(lenient.unprotectWithHeaders(Destination.kafkaTopic("misc"),
                ledger.protect(Destination.kafkaTopic("misc"), MESSAGE)).payload()).isEqualTo(MESSAGE);
    }

    @Test
    void repliesGoBackToTheRequester() throws Exception {
        UnprotectedPayload request = hub.unprotectWithHeaders(Destination.httpPath("/api"), ledger.protect(MESSAGE));
        String reply = hub.protectReply(Destination.httpPath("/api"), request, MESSAGE);
        assertThat(JWEObject.parse(reply).getHeader().getKeyID()).isEqualTo("ledger-enc-t1");
        assertThat(ledger.unprotect(reply)).isEqualTo(MESSAGE);
    }

    @Test
    void explicitReplyKeyWins() throws Exception {
        PayloadProtector mapped = PayloadProtector.builder().keyProvider(net.get("hub"))
                .routes(Routes.builder().replyKey("ledger-sig-*", "payments-enc-t1").build()).build();
        UnprotectedPayload request = mapped.unprotectWithHeaders(ledger.protect(MESSAGE));
        String reply = mapped.protectReply(Destination.httpPath("/api"), request, MESSAGE);
        assertThat(JWEObject.parse(reply).getHeader().getKeyID()).isEqualTo("payments-enc-t1");
    }

    @Test
    void routeSwitchAndPolicy() {
        assertThat(hub.isEnabled(Destination.kafkaTopic("audit.events"))).isFalse();
        // Switching a route off only stops outbound protection; clear inbound payloads stay rejected.
        assertThat(hub.inboundPolicy(Destination.kafkaTopic("audit.events"))).isEqualTo(InboundPolicy.REQUIRED);
        assertThat(hub.isEnabled(PAY_REQ)).isTrue();
        assertThat(hub.inboundPolicy(PAY_REQ)).isEqualTo(InboundPolicy.REQUIRED);
        assertThatThrownBy(() -> hub.acceptInbound(Destination.kafkaTopic("audit.events"), "plain"))
                .isInstanceOf(MleException.class).extracting("reason").isEqualTo(Reason.UNPROTECTED_PAYLOAD);
        assertThatThrownBy(() -> hub.acceptInbound(PAY_RES, "plain"))
                .isInstanceOf(MleException.class).extracting("reason").isEqualTo(Reason.UNPROTECTED_PAYLOAD);
    }

    @Test
    void legacySinglePartnerConfigStillWorks() {
        var parties = KeyProviders.generateTestParties();
        PayloadProtector alice = PayloadProtector.builder().keyProvider(parties.alice()).build();
        PayloadProtector bob = PayloadProtector.builder().keyProvider(parties.bob()).build();
        assertThat(bob.unprotect(alice.protect(Destination.kafkaTopic("any"), MESSAGE))).isEqualTo(MESSAGE);
        UnprotectedPayload req = bob.unprotectWithHeaders(Destination.httpPath("/x"), alice.protect(MESSAGE));
        assertThat(alice.unprotect(bob.protectReply(Destination.httpPath("/x"), req, MESSAGE))).isEqualTo(MESSAGE);
    }

    @Test
    void cryptoObjectsAreBuiltOncePerKeyAndSharedAcrossThreads() throws Exception {
        PayloadProtector fresh = PayloadProtector.builder().keyProvider(net.get("hub"))
                .routes(hub.routes()).build();
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            java.util.List<Future<byte[]>> results = new java.util.ArrayList<>();
            for (int i = 0; i < 64; i++) {
                Destination d = i % 2 == 0 ? PAY_REQ : LEDGER_REQ;
                PayloadProtector receiver = i % 2 == 0 ? payments : ledger;
                results.add(pool.submit(() -> receiver.unprotect(fresh.protect(d, MESSAGE))));
            }
            for (Future<byte[]> f : results) {
                assertThat(f.get()).isEqualTo(MESSAGE);
            }
        } finally {
            pool.shutdown();
        }
        // one signer (hub-sig) and one encrypter per partner
        assertThat(((JosePayloadProtector) fresh).cachedCryptoObjects()).isEqualTo(3);
    }
}

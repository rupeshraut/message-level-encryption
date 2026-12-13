package io.mle.jms;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JWEObject;
import io.mle.core.PayloadProtector;
import io.mle.core.key.KeyProvider;
import io.mle.core.key.KeyProviders;
import io.mle.core.route.Route;
import io.mle.core.route.Routes;
import jakarta.jms.Connection;
import jakarta.jms.ConnectionFactory;
import jakarta.jms.JMSContext;
import jakarta.jms.JMSException;
import jakarta.jms.JMSRuntimeException;
import jakarta.jms.MessageProducer;
import jakarta.jms.Session;
import jakarta.jms.TextMessage;
import java.util.Map;
import org.apache.activemq.artemis.core.config.impl.ConfigurationImpl;
import org.apache.activemq.artemis.core.server.embedded.EmbeddedActiveMQ;
import org.apache.activemq.artemis.jms.client.ActiveMQConnectionFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/** One app talking to two partners over JMS queues, each queue with its own partner key (embedded Artemis). */
class MultiPartnerJmsTest {

    static final long WAIT = 5_000;
    static EmbeddedActiveMQ broker;
    static Map<String, KeyProvider> net;
    static ConnectionFactory hub;
    static ConnectionFactory payments;
    static ConnectionFactory ledger;

    @BeforeAll
    static void start() throws Exception {
        broker = new EmbeddedActiveMQ();
        broker.setConfiguration(new ConfigurationImpl().setName("multi")
                .setPersistenceEnabled(false).setSecurityEnabled(false)
                .addAcceptorConfiguration("in-vm", "vm://7"));
        broker.start();
        net = KeyProviders.generateTestNetwork("hub", "payments", "ledger");
        PayloadProtector hubProtector = PayloadProtector.builder().keyProvider(net.get("hub")).routes(Routes.builder()
                .route(Route.jmsQueue("PAY.REQ").encryptTo("payments-enc-t1"))
                .route(Route.jmsQueue("PAY.RES").acceptFrom("payments-sig-*"))
                .route(Route.jmsQueue("LEDGER.*").encryptTo("ledger-enc-t1"))
                .build()).build();
        hub = MleConnectionFactories.wrap(raw(), hubProtector);
        payments = MleConnectionFactories.wrap(raw(), PayloadProtector.builder().keyProvider(net.get("payments")).build());
        ledger = MleConnectionFactories.wrap(raw(), PayloadProtector.builder().keyProvider(net.get("ledger")).build());
    }

    @AfterAll
    static void stop() throws Exception {
        broker.stop();
    }

    static ConnectionFactory raw() {
        return new ActiveMQConnectionFactory("vm://7");
    }

    @Test
    void classicProducerEncryptsPerQueue() throws Exception {
        try (Connection c = hub.createConnection()) {
            Session s = c.createSession(false, Session.AUTO_ACKNOWLEDGE);
            s.createProducer(s.createQueue("PAY.REQ")).send(s.createTextMessage("pay"));
            MessageProducer anonymous = s.createProducer(null);
            anonymous.send(s.createQueue("LEDGER.REQ"), s.createTextMessage("book"));
        }
        assertThat(kidOnWire("PAY.REQ")).isEqualTo("payments-enc-t1");
        assertThat(kidOnWire("LEDGER.REQ")).isEqualTo("ledger-enc-t1");
    }

    @Test
    void simplifiedApiEncryptsPerQueueAndPartnersDecrypt() {
        try (JMSContext ctx = hub.createContext()) {
            ctx.createProducer().send(ctx.createQueue("PAY.REQ"), "pay");
            ctx.createProducer().send(ctx.createQueue("LEDGER.REQ"), "book");
        }
        try (JMSContext ctx = payments.createContext()) {
            assertThat(ctx.createConsumer(ctx.createQueue("PAY.REQ")).receiveBody(String.class, WAIT)).isEqualTo("pay");
        }
        try (JMSContext ctx = ledger.createContext()) {
            assertThat(ctx.createConsumer(ctx.createQueue("LEDGER.REQ")).receiveBody(String.class, WAIT)).isEqualTo("book");
        }
    }

    @Test
    void responseQueueRejectsOtherPartners() {
        try (JMSContext ctx = payments.createContext()) {
            ctx.createProducer().send(ctx.createQueue("PAY.RES"), "ok");
        }
        try (JMSContext ctx = hub.createContext()) {
            assertThat(ctx.createConsumer(ctx.createQueue("PAY.RES")).receiveBody(String.class, WAIT)).isEqualTo("ok");
        }
        try (JMSContext ctx = ledger.createContext()) {
            ctx.createProducer().send(ctx.createQueue("PAY.RES"), "forged");
        }
        try (JMSContext ctx = hub.createContext()) {
            assertThatThrownBy(() -> ctx.createConsumer(ctx.createQueue("PAY.RES")).receiveBody(String.class, WAIT))
                    .isInstanceOf(JMSRuntimeException.class).hasMessageContaining("not allowed");
        }
    }

    private static String kidOnWire(String queue) throws Exception {
        try (Connection c = raw().createConnection()) {
            c.start();
            Session s = c.createSession(false, Session.AUTO_ACKNOWLEDGE);
            TextMessage m = (TextMessage) s.createConsumer(s.createQueue(queue)).receive(WAIT);
            if (m == null) throw new JMSException("nothing on " + queue);
            return JWEObject.parse(m.getText()).getHeader().getKeyID();
        }
    }
}

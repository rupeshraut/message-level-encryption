package io.mle.jms;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.mle.core.DuplicateMarking;
import io.mle.core.InMemoryReplayCache;
import io.mle.core.PayloadProtector;
import io.mle.core.key.KeyProviders;
import io.mle.core.route.Route;
import io.mle.core.route.Routes;
import jakarta.jms.Connection;
import jakarta.jms.ConnectionFactory;
import jakarta.jms.JMSException;
import jakarta.jms.MessageConsumer;
import jakarta.jms.Session;
import jakarta.jms.TextMessage;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import org.apache.activemq.artemis.core.config.impl.ConfigurationImpl;
import org.apache.activemq.artemis.core.server.embedded.EmbeddedActiveMQ;
import org.apache.activemq.artemis.jms.client.ActiveMQConnectionFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/** Transacted JMS: ids are recorded on commit, dropped on rollback (embedded Artemis). */
class DeferredMarkingJmsTest {

    static EmbeddedActiveMQ broker;

    @BeforeAll
    static void start() throws Exception {
        broker = new EmbeddedActiveMQ();
        broker.setConfiguration(new ConfigurationImpl().setName("deferred")
                .setPersistenceEnabled(false).setSecurityEnabled(false)
                .addAcceptorConfiguration("in-vm", "vm://8"));
        broker.start();
    }

    @AfterAll
    static void stop() throws Exception {
        broker.stop();
    }

    @Test
    void rollbackKeepsTheMessageAcceptableCommitRecordsIt() throws Exception {
        KeyProviders.TestParties parties = KeyProviders.generateTestParties();
        PayloadProtector receiver = PayloadProtector.builder().keyProvider(parties.bob())
                .replayCache(new InMemoryReplayCache())
                .routes(Routes.builder().route(Route.jmsQueue("ORDERS").maxMessageAge(Duration.ofDays(7))
                        .detectDuplicates(true).duplicateMarking(DuplicateMarking.AFTER_PROCESSING)).build())
                .build();
        String jose = PayloadProtector.builder().keyProvider(parties.alice()).build()
                .protect(io.mle.core.route.Destination.jmsQueue("ORDERS"), "order-1".getBytes(StandardCharsets.UTF_8));
        ConnectionFactory raw = new ActiveMQConnectionFactory("vm://8");
        try (Connection c = raw.createConnection()) {
            Session s = c.createSession(false, Session.AUTO_ACKNOWLEDGE);
            var p = s.createProducer(s.createQueue("ORDERS"));
            p.send(s.createTextMessage(jose));
            p.send(s.createTextMessage(jose)); // a replay of the same message
        }

        ConnectionFactory wrapped = MleConnectionFactories.wrap(raw, receiver);
        try (Connection c = wrapped.createConnection()) {
            c.start();
            Session s = c.createSession(true, Session.SESSION_TRANSACTED);
            MessageConsumer consumer = s.createConsumer(s.createQueue("ORDERS"));

            assertThat(((TextMessage) consumer.receive(5000)).getText()).isEqualTo("order-1");
            s.rollback(); // processing failed: redelivered and accepted again
            assertThat(((TextMessage) consumer.receive(5000)).getText()).isEqualTo("order-1");
            s.commit(); // now the id is recorded

            assertThatThrownBy(() -> consumer.receive(5000))
                    .isInstanceOf(JMSException.class).hasMessageContaining("already processed");
            s.rollback();
        }
    }
}

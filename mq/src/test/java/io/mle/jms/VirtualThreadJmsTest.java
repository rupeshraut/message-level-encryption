package io.mle.jms;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.mle.core.DuplicateMarking;
import io.mle.core.InMemoryReplayCache;
import io.mle.core.PayloadProtector;
import io.mle.core.key.KeyProviders;
import io.mle.core.route.Route;
import io.mle.core.route.Routes;
import io.mle.testing.VirtualThreads;
import jakarta.jms.Connection;
import jakarta.jms.ConnectionFactory;
import jakarta.jms.JMSException;
import jakarta.jms.Session;
import jakarta.jms.TextMessage;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.apache.activemq.artemis.core.config.impl.ConfigurationImpl;
import org.apache.activemq.artemis.core.server.embedded.EmbeddedActiveMQ;
import org.apache.activemq.artemis.jms.client.ActiveMQConnectionFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.core.task.SimpleAsyncTaskExecutor;
import org.springframework.jms.listener.DefaultMessageListenerContainer;

/**
 * Wrapped JMS on Java 21+ virtual threads: senders on virtual threads, and a Spring listener
 * container whose consumers run on virtual threads (what spring.threads.virtual.enabled=true gives a
 * Boot app) in transacted sessions with duplicate detection. Skipped on Java 17-20.
 */
class VirtualThreadJmsTest {

    static EmbeddedActiveMQ broker;

    @BeforeAll
    static void start() throws Exception {
        assumeTrue(VirtualThreads.available(), "virtual threads need Java 21+");
        broker = new EmbeddedActiveMQ();
        broker.setConfiguration(new ConfigurationImpl().setName("virtual")
                .setPersistenceEnabled(false).setSecurityEnabled(false)
                .addAcceptorConfiguration("in-vm", "vm://9"));
        broker.start();
    }

    @AfterAll
    static void stop() throws Exception {
        if (broker != null) {
            broker.stop();
        }
    }

    @Test
    void sendersAndListenerOnVirtualThreads() throws Exception {
        int messages = 100;
        KeyProviders.TestParties parties = KeyProviders.generateTestParties();
        PayloadProtector sender = PayloadProtector.builder().keyProvider(parties.alice()).build();
        PayloadProtector receiver = PayloadProtector.builder().keyProvider(parties.bob())
                .replayCache(new InMemoryReplayCache())
                .routes(Routes.builder().route(Route.jmsQueue("VT.ORDERS").maxMessageAge(Duration.ofDays(1))
                        .detectDuplicates(true).duplicateMarking(DuplicateMarking.AFTER_PROCESSING)).build())
                .build();
        ConnectionFactory raw = new ActiveMQConnectionFactory("vm://9");
        ConnectionFactory sending = MleConnectionFactories.wrap(raw, sender);
        ConnectionFactory receiving = MleConnectionFactories.wrap(raw, receiver);

        Set<String> received = ConcurrentHashMap.newKeySet();
        AtomicBoolean allVirtual = new AtomicBoolean(true);
        CountDownLatch done = new CountDownLatch(messages);
        SimpleAsyncTaskExecutor virtualExecutor = new SimpleAsyncTaskExecutor("mle-vt-");
        virtualExecutor.setVirtualThreads(true);
        DefaultMessageListenerContainer container = new DefaultMessageListenerContainer();
        container.setConnectionFactory(receiving);
        container.setDestinationName("VT.ORDERS");
        container.setSessionTransacted(true);
        container.setConcurrentConsumers(4);
        container.setTaskExecutor(virtualExecutor);
        container.setMessageListener((jakarta.jms.MessageListener) m -> {
            allVirtual.compareAndSet(true, VirtualThreads.isCurrentThreadVirtual());
            try {
                received.add(((TextMessage) m).getText());
            } catch (JMSException e) {
                throw new IllegalStateException(e);
            }
            done.countDown();
        });

        List<String> pinned;
        try (Connection c = sending.createConnection()) {
            pinned = VirtualThreads.runAndReportPinning(() -> {
                container.afterPropertiesSet();
                container.start();
                VirtualThreads.runConcurrently(messages, () -> {
                    // A Session is single-threaded: one per sending virtual thread.
                    Session s = c.createSession(false, Session.AUTO_ACKNOWLEDGE);
                    try {
                        String body = "order-" + java.util.UUID.randomUUID();
                        s.createProducer(s.createQueue("VT.ORDERS")).send(s.createTextMessage(body));
                        return body;
                    } finally {
                        s.close();
                    }
                });
                return done.await(30, TimeUnit.SECONDS);
            });
        } finally {
            container.shutdown();
        }

        assertThat(received).hasSize(messages).allMatch(t -> t.startsWith("order-"));
        assertThat(allVirtual).isTrue();
        assertThat(pinned).isEmpty();
    }
}

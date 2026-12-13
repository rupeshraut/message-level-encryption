package io.mle.jms;

import jakarta.jms.ConnectionFactory;
import org.apache.activemq.artemis.core.config.impl.ConfigurationImpl;
import org.apache.activemq.artemis.core.server.embedded.EmbeddedActiveMQ;
import org.apache.activemq.artemis.jms.client.ActiveMQConnectionFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;

/** Fast, Docker-free run of the scenarios on an embedded Artemis broker. */
class ArtemisJmsTest extends JmsScenarios {

    static EmbeddedActiveMQ broker;

    @BeforeAll
    static void start() throws Exception {
        broker = new EmbeddedActiveMQ();
        broker.setConfiguration(new ConfigurationImpl()
                .setPersistenceEnabled(false).setSecurityEnabled(false)
                .addAcceptorConfiguration("in-vm", "vm://0"));
        broker.start();
    }

    @AfterAll
    static void stop() throws Exception {
        broker.stop();
    }

    @Override
    ConnectionFactory rawFactory() {
        return new ActiveMQConnectionFactory("vm://0");
    }

    @Override
    String queueName() {
        return "mle.test";
    }
}

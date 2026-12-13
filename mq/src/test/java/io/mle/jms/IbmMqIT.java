package io.mle.jms;

import com.ibm.mq.jakarta.jms.MQConnectionFactory;
import com.ibm.msg.client.jakarta.wmq.WMQConstants;
import jakarta.jms.ConnectionFactory;
import jakarta.jms.JMSException;
import java.time.Duration;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/**
 * Real IBM MQ queue manager (developer image, default dev objects: QM1, DEV.APP.SVRCONN, DEV.QUEUE.1).
 * Image is configurable with -Dmle.ibmmq.image, because icr.io/ibm-messaging/mq is the current one.
 */
@Testcontainers(disabledWithoutDocker = true)
class IbmMqIT extends JmsScenarios {

    @Container
    static final GenericContainer<?> MQ = new GenericContainer<>(System.getProperty("mle.ibmmq.image", "ibmcom/mq:latest"))
            .withEnv("LICENSE", "accept")
            .withEnv("MQ_QMGR_NAME", "QM1")
            .withEnv("MQ_APP_PASSWORD", "passw0rd")
            .withExposedPorts(1414)
            .waitingFor(Wait.forLogMessage(".*AMQ5026I.*", 1).withStartupTimeout(Duration.ofMinutes(3)));

    @Override
    ConnectionFactory rawFactory() {
        try {
            MQConnectionFactory cf = new MQConnectionFactory();
            cf.setHostName(MQ.getHost());
            cf.setPort(MQ.getMappedPort(1414));
            cf.setQueueManager("QM1");
            cf.setChannel("DEV.APP.SVRCONN");
            cf.setTransportType(WMQConstants.WMQ_CM_CLIENT);
            cf.setBooleanProperty(WMQConstants.USER_AUTHENTICATION_MQCSP, true);
            cf.setStringProperty(WMQConstants.USERID, "app");
            cf.setStringProperty(WMQConstants.PASSWORD, "passw0rd");
            return cf;
        } catch (JMSException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    String queueName() {
        return "DEV.QUEUE.1";
    }
}

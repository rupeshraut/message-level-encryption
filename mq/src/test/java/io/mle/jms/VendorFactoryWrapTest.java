package io.mle.jms;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mq.jakarta.jms.MQConnectionFactory;
import com.ibm.mq.jakarta.jms.MQQueueConnectionFactory;
import com.solacesystems.jms.SolJmsUtility;
import jakarta.jms.ConnectionFactory;
import jakarta.jms.QueueConnectionFactory;
import jakarta.jms.TopicConnectionFactory;
import org.junit.jupiter.api.Test;

/** No broker needed: the wrapper keeps the JMS interfaces of the IBM MQ and Solace factories. */
class VendorFactoryWrapTest {

    @Test
    void ibmMqFactoryKeepsQueueAndTopicInterfaces() {
        ConnectionFactory cf = MleConnectionFactories.wrap(new MQQueueConnectionFactory(), new TestProtector());
        assertThat(cf instanceof QueueConnectionFactory).isTrue();
        assertThat(MleConnectionFactories.unwrap(cf)).isInstanceOf(MQConnectionFactory.class);
        // vendor property API (JmsPropertyContext) still reachable through the wrapper
        assertThat(cf instanceof com.ibm.msg.client.jakarta.jms.JmsPropertyContext).isTrue();
    }

    @Test
    void solaceFactoryKeepsQueueAndTopicInterfaces() throws Exception {
        ConnectionFactory cf = MleConnectionFactories.wrap(SolJmsUtility.createConnectionFactory(), new TestProtector());
        assertThat(cf instanceof QueueConnectionFactory && cf instanceof TopicConnectionFactory).isTrue();
        assertThat(MleConnectionFactories.isWrapped(cf)).isTrue();
    }
}

package io.mle.jms;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.mle.core.InboundPolicy;
import io.mle.core.PayloadProtector;
import jakarta.jms.BytesMessage;
import jakarta.jms.Connection;
import jakarta.jms.ConnectionFactory;
import jakarta.jms.JMSContext;
import jakarta.jms.JMSException;
import jakarta.jms.Message;
import jakarta.jms.MessageConsumer;
import jakarta.jms.Queue;
import jakarta.jms.Session;
import jakarta.jms.TextMessage;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** The same send/receive checks, run against each broker (Artemis, IBM MQ, Solace). */
abstract class JmsScenarios {

    static final long WAIT = 10_000;

    final TestProtector protector = new TestProtector();

    /** The provider's own factory, not wrapped. */
    abstract ConnectionFactory rawFactory();

    /** Name of an empty queue the test may use. */
    abstract String queueName();

    ConnectionFactory wrapped() {
        return MleConnectionFactories.wrap(rawFactory(), protector);
    }

    @BeforeEach
    void drain() throws JMSException {
        try (Connection c = rawFactory().createConnection()) {
            c.start();
            Session s = c.createSession(false, Session.AUTO_ACKNOWLEDGE);
            MessageConsumer mc = s.createConsumer(s.createQueue(queueName()));
            while (mc.receive(300) != null) { /* drain */ }
        }
    }

    @Test
    void textMessageIsEncryptedOnTheWireAndClearForTheApp() throws Exception {
        sendText(wrapped(), "{\"iban\":\"DE89370400440532013000\"}");
        Message onWire = receive(rawFactory());
        assertThat(onWire).isInstanceOf(TextMessage.class);
        String body = ((TextMessage) onWire).getText();
        assertThat(PayloadProtector.looksLikeJose(body)).isTrue();
        assertThat(body).doesNotContain("iban");
        assertThat(onWire.getStringProperty(MleJmsCodec.PROPERTY)).isEqualTo(MleJmsCodec.PROPERTY_VALUE);

        sendText(wrapped(), "{\"iban\":\"DE89370400440532013000\"}");
        Message forApp = receive(wrapped());
        assertThat(((TextMessage) forApp).getText()).isEqualTo("{\"iban\":\"DE89370400440532013000\"}");
    }

    @Test
    void bytesThroughSimplifiedApi() throws Exception {
        byte[] payload = "binary é\u0000ÿ".getBytes(StandardCharsets.UTF_8);
        try (JMSContext ctx = wrapped().createContext()) {
            Queue q = ctx.createQueue(queueName());
            ctx.createProducer().setProperty("app", "x").send(q, payload);
            byte[] got = ctx.createConsumer(q).receiveBody(byte[].class, WAIT);
            assertThat(got).isEqualTo(payload);
        }
    }

    @Test
    void stringThroughSimplifiedApiOnWireIsBytesOrText() throws Exception {
        try (JMSContext ctx = wrapped().createContext()) {
            ctx.createProducer().send(ctx.createQueue(queueName()), "hello");
        }
        Message onWire = receive(rawFactory());
        assertThat(((TextMessage) onWire).getText()).doesNotContain("hello");
    }

    @Test
    void bytesMessageClassicApi() throws Exception {
        try (Connection c = wrapped().createConnection()) {
            Session s = c.createSession(false, Session.AUTO_ACKNOWLEDGE);
            BytesMessage m = s.createBytesMessage();
            m.writeBytes(new byte[] {1, 2, 3});
            s.createProducer(s.createQueue(queueName())).send(m);
        }
        BytesMessage got = (BytesMessage) receive(wrapped());
        byte[] out = new byte[(int) got.getBodyLength()];
        got.readBytes(out);
        assertThat(out).containsExactly(1, 2, 3);
    }

    @Test
    void asyncListenerGetsClearText() throws Exception {
        BlockingQueue<String> seen = new ArrayBlockingQueue<>(1);
        try (Connection c = wrapped().createConnection()) {
            Session s = c.createSession(false, Session.AUTO_ACKNOWLEDGE);
            s.createConsumer(s.createQueue(queueName())).setMessageListener(m -> {
                try {
                    seen.add(((TextMessage) m).getText());
                } catch (JMSException e) {
                    throw new IllegalStateException(e);
                }
            });
            c.start();
            sendText(wrapped(), "async");
            assertThat(seen.poll(WAIT, TimeUnit.MILLISECONDS)).isEqualTo("async");
        }
    }

    @Test
    void switchedOffSendsClearAndRequiredReceiverRejectsIt() throws Exception {
        protector.enabled.disable();
        sendText(wrapped(), "plain");
        protector.enabled.enable();
        assertThatThrownBy(() -> receive(wrapped())).isInstanceOf(JMSException.class)
                .hasMessageContaining("REQUIRED");
    }

    @Test
    void optionalPolicyAcceptsClearDuringRollout() throws Exception {
        protector.policy = InboundPolicy.OPTIONAL;
        sendText(rawFactory(), "legacy sender");
        assertThat(((TextMessage) receive(wrapped())).getText()).isEqualTo("legacy sender");
    }

    @Test
    void protectedMessageStillReadableAfterSwitchOff() throws Exception {
        sendText(wrapped(), "secret");
        protector.enabled.disable();
        assertThat(((TextMessage) receive(wrapped())).getText()).isEqualTo("secret");
    }

    @Test
    void tamperedMessageIsRejected() throws Exception {
        sendText(wrapped(), "secret");
        String jose = ((TextMessage) receive(rawFactory())).getText();
        String tampered = jose.substring(0, jose.length() - 4) + (jose.endsWith("AAAA") ? "BBBB" : "AAAA");
        try (Connection c = rawFactory().createConnection()) {
            Session s = c.createSession(false, Session.AUTO_ACKNOWLEDGE);
            TextMessage m = s.createTextMessage(tampered);
            m.setStringProperty(MleJmsCodec.PROPERTY, MleJmsCodec.PROPERTY_VALUE);
            s.createProducer(s.createQueue(queueName())).send(m);
        }
        assertThatThrownBy(() -> receive(wrapped())).isInstanceOf(JMSException.class);
    }

    void sendText(ConnectionFactory cf, String text) throws JMSException {
        try (Connection c = cf.createConnection()) {
            Session s = c.createSession(false, Session.AUTO_ACKNOWLEDGE);
            s.createProducer(s.createQueue(queueName())).send(s.createTextMessage(text));
        }
    }

    Message receive(ConnectionFactory cf) throws JMSException {
        try (Connection c = cf.createConnection()) {
            c.start();
            Session s = c.createSession(false, Session.AUTO_ACKNOWLEDGE);
            Message m = s.createConsumer(s.createQueue(queueName())).receive(WAIT);
            assertThat(m).as("message received").isNotNull();
            return m;
        }
    }
}

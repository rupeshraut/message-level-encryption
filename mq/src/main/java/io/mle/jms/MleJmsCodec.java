package io.mle.jms;

import io.mle.core.InboundPolicy;
import io.mle.core.PayloadProtector;
import io.mle.core.PendingReplayMark;
import io.mle.core.UnprotectedPayload;
import io.mle.core.route.Destination;
import jakarta.jms.Queue;
import jakarta.jms.Topic;
import jakarta.jms.BytesMessage;
import jakarta.jms.JMSException;
import jakarta.jms.Message;
import jakarta.jms.MessageFormatException;
import jakarta.jms.StreamMessage;
import jakarta.jms.TextMessage;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * Protects and unprotects the body of JMS {@link TextMessage}s and {@link BytesMessage}s in place.
 *
 * <p>A protected message carries the string property {@value #PROPERTY} = {@value #PROPERTY_VALUE}
 * (a plain identifier, so IBM MQ and Solace both accept it). Text bodies stay text and bytes bodies
 * stay bytes, which keeps non-Java consumers (MQ MQSTR/ MQ binary, Solace SMF) working.
 *
 * <p>Each message is protected for its JMS destination: the protector's routes pick the partner key
 * per queue or topic ({@code SETTLE.REQ} to {@code settle-enc-...}), restrict which partner signing
 * keys are accepted on it, and can switch protection off for it. Inbound, the destination is read
 * from {@link Message#getJMSDestination()}. Unrouted destinations use the defaults.
 *
 * <p>Other message types (Map, Object, Stream) are not supported: sending one while protection is on
 * fails with {@link JMSException} rather than going out in clear.
 */
public final class MleJmsCodec {

    public static final String PROPERTY = "mleProtected";
    public static final String PROPERTY_VALUE = "jose";

    private final PayloadProtector protector;

    public MleJmsCodec(PayloadProtector protector) {
        this.protector = Objects.requireNonNull(protector, "protector");
    }

    public PayloadProtector protector() {
        return protector;
    }

    public boolean enabled() {
        return protector.isEnabled();
    }

    /** Whether messages to {@code destination} are protected right now (global and route switch). */
    public boolean enabled(jakarta.jms.Destination destination) throws JMSException {
        return protector.isEnabled(destinationOf(destination));
    }

    /** Encrypts/signs the message body before send, for the default route. No-op when protection is off. */
    public void protect(Message m) throws JMSException {
        protect(m, null);
    }

    /**
     * Encrypts/signs the message body before it is sent to {@code destination}, with that
     * destination's route. No-op when protection is off for it.
     */
    public void protect(Message m, jakarta.jms.Destination destination) throws JMSException {
        Destination d = destinationOf(destination);
        if (m == null || !protector.isEnabled(d) || isProtected(m)) {
            return; // isProtected: avoid double protection when factories are wrapped twice
        }
        if (m instanceof TextMessage t) {
            String text = t.getText();
            if (text == null) return;
            t.setText(protector.protect(d, text.getBytes(StandardCharsets.UTF_8)));
        } else if (m instanceof BytesMessage b) {
            b.reset();
            byte[] plain = readAll(b);
            b.clearBody();
            b.writeBytes(protector.protect(d, plain).getBytes(StandardCharsets.US_ASCII));
        } else if (hasBody(m)) {
            throw new JMSException("Message level encryption supports only TextMessage and BytesMessage, got "
                    + m.getClass().getName());
        } else {
            return; // header-only message: nothing to protect
        }
        m.setStringProperty(PROPERTY, PROPERTY_VALUE);
    }

    /**
     * Verifies/decrypts a received message body in place. Rejects clear bodies under REQUIRED policy.
     * A message id still to be recorded ({@code DuplicateMarking.AFTER_PROCESSING}) is recorded right away;
     * the connection-factory wrapper uses {@link #unprotectDeferred} instead and records it on commit
     * or when the listener returns.
     */
    public Message unprotect(Message m) throws JMSException {
        PendingReplayMark mark = unprotectDeferred(m);
        protector.confirmProcessed(mark);
        return m;
    }

    /**
     * Like {@link #unprotect(Message)}, but returns the message id still to be recorded (or {@code null})
     * instead of recording it. Pass it to {@code protector().confirmProcessed(mark)} once the message
     * was processed successfully.
     */
    public PendingReplayMark unprotectDeferred(Message m) throws JMSException {
        return unprotectDeferred(m, null);
    }

    /**
     * Like {@link #unprotectDeferred(Message)}, with the route taken from {@code receivedOn}, the queue or
     * topic the consumer reads. Prefer this: the message's JMSDestination header is written by the sender.
     * {@code null} falls back to that header.
     */
    public PendingReplayMark unprotectDeferred(Message m, jakarta.jms.Destination receivedOn) throws JMSException {
        if (m == null) {
            return null;
        }
        boolean marked = isProtected(m);
        Destination d = destinationOf(receivedOn != null ? receivedOn : m.getJMSDestination());
        if (m instanceof TextMessage t) {
            String text = t.getText();
            if (text != null && (marked || PayloadProtector.looksLikeJose(text))) {
                UnprotectedPayload result = decrypt(text, m, d);
                t.clearBody();
                t.setText(new String(result.payload(), StandardCharsets.UTF_8));
                return result.pendingMark();
            }
        } else if (m instanceof BytesMessage b) {
            b.reset();
            byte[] body = readAll(b);
            String text = new String(body, StandardCharsets.US_ASCII);
            if (marked || PayloadProtector.looksLikeJose(text)) {
                UnprotectedPayload result = decrypt(text, m, d);
                b.clearBody();
                b.writeBytes(result.payload());
                b.reset(); // back to read-only mode, as the application expects
                return result.pendingMark();
            }
            b.reset();
        }
        // The switches only control outbound protection: clear bodies need an explicit OPTIONAL policy.
        if (protector.inboundPolicy(d) == InboundPolicy.REQUIRED && hasBody(m)) {
            throw new JMSException("Unprotected message " + m.getJMSMessageID()
                    + " rejected (inbound policy REQUIRED)");
        }
        return null;
    }

    private UnprotectedPayload decrypt(String jose, Message m, Destination d) throws JMSException {
        try {
            return protector.unprotectWithHeaders(d, jose);
        } catch (RuntimeException e) {
            JMSException je = new JMSException("Cannot verify/decrypt message " + m.getJMSMessageID() + ": " + e.getMessage());
            je.initCause(e);
            je.setLinkedException(e);
            throw je;
        }
    }

    /**
     * Route key for a JMS destination: {@code jms-queue} or {@code jms-topic} with the provider's
     * queue or topic name (a {@code queue:///} or {@code topic://} URI prefix and query are dropped).
     * {@code null} for null or unknown destination types, which then use the defaults.
     */
    public static Destination destinationOf(jakarta.jms.Destination destination) throws JMSException {
        if (destination instanceof Queue q) {
            return Destination.jmsQueue(cleanName(q.getQueueName()));
        }
        if (destination instanceof Topic t) {
            return Destination.jmsTopic(cleanName(t.getTopicName()));
        }
        return null;
    }

    private static String cleanName(String name) {
        if (name == null) return "";
        String n = name;
        if (n.startsWith("queue:///")) n = n.substring(9);
        else if (n.startsWith("topic://")) n = n.substring(8);
        int q = n.indexOf('?');
        return q >= 0 ? n.substring(0, q) : n;
    }

    public static boolean isProtected(Message m) throws JMSException {
        return PROPERTY_VALUE.equals(m.getStringProperty(PROPERTY));
    }

    private static boolean hasBody(Message m) throws JMSException {
        if (m instanceof StreamMessage) return true;
        try {
            return m.getBody(Object.class) != null;
        } catch (MessageFormatException e) {
            return true;
        }
    }

    private static byte[] readAll(BytesMessage b) throws JMSException {
        byte[] out = new byte[Math.toIntExact(b.getBodyLength())];
        b.readBytes(out);
        return out;
    }
}

package io.mle.jms;

import io.mle.core.InboundPolicy;
import io.mle.core.PayloadProtector;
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

    /** Encrypts/signs the message body before send. No-op when protection is off. */
    public void protect(Message m) throws JMSException {
        if (m == null || !enabled() || isProtected(m)) {
            return; // isProtected: avoid double protection when factories are wrapped twice
        }
        if (m instanceof TextMessage t) {
            String text = t.getText();
            if (text == null) return;
            t.setText(protector.protect(text.getBytes(StandardCharsets.UTF_8)));
        } else if (m instanceof BytesMessage b) {
            b.reset();
            byte[] plain = readAll(b);
            b.clearBody();
            b.writeBytes(protector.protect(plain).getBytes(StandardCharsets.US_ASCII));
        } else if (hasBody(m)) {
            throw new JMSException("Message level encryption supports only TextMessage and BytesMessage, got "
                    + m.getClass().getName());
        } else {
            return; // header-only message: nothing to protect
        }
        m.setStringProperty(PROPERTY, PROPERTY_VALUE);
    }

    /** Verifies/decrypts a received message body in place. Rejects clear bodies under REQUIRED policy. */
    public Message unprotect(Message m) throws JMSException {
        if (m == null) {
            return null;
        }
        boolean marked = isProtected(m);
        if (m instanceof TextMessage t) {
            String text = t.getText();
            if (text != null && (marked || PayloadProtector.looksLikeJose(text))) {
                byte[] plain = decrypt(text, m);
                t.clearBody();
                t.setText(new String(plain, StandardCharsets.UTF_8));
                return m;
            }
        } else if (m instanceof BytesMessage b) {
            b.reset();
            byte[] body = readAll(b);
            String text = new String(body, StandardCharsets.US_ASCII);
            if (marked || PayloadProtector.looksLikeJose(text)) {
                byte[] plain = decrypt(text, m);
                b.clearBody();
                b.writeBytes(plain);
                b.reset(); // back to read-only mode, as the application expects
                return m;
            }
            b.reset();
        }
        if (enabled() && protector.inboundPolicy() == InboundPolicy.REQUIRED && hasBody(m)) {
            throw new JMSException("Unprotected message " + m.getJMSMessageID()
                    + " rejected (inbound policy REQUIRED)");
        }
        return m;
    }

    private byte[] decrypt(String jose, Message m) throws JMSException {
        try {
            return protector.unprotect(jose);
        } catch (RuntimeException e) {
            JMSException je = new JMSException("Cannot verify/decrypt message " + m.getJMSMessageID() + ": " + e.getMessage());
            je.initCause(e);
            je.setLinkedException(e);
            throw je;
        }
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

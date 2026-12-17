package io.mle.kafka;

import io.mle.core.InboundPolicy;
import io.mle.core.PayloadProtector;
import io.mle.core.UnprotectedPayload;
import io.mle.core.route.Destination;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Objects;
import org.apache.kafka.common.errors.SerializationException;
import org.apache.kafka.common.header.Header;
import org.apache.kafka.common.header.Headers;
import org.apache.kafka.common.serialization.ByteArrayDeserializer;
import org.apache.kafka.common.serialization.Deserializer;

/**
 * Deserializer that verifies and decrypts values written by {@link MleSerializer}, then hands the
 * plaintext bytes to a delegate deserializer.
 *
 * <ul>
 *   <li>Marked (header) or JOSE-shaped values are always unprotected, even when protection is
 *       switched off, so a switch-off never leaves consumers with unreadable records.</li>
 *   <li>Unprotected values are rejected when the protector's {@link InboundPolicy} is REQUIRED,
 *       whether or not protection is switched on; with OPTIONAL they pass through (useful during rollout).</li>
 *   <li>Per topic, the protector's routes can restrict which partner signing keys are accepted
 *       ({@code payments.response} only from {@code payments-sig-*}), override the inbound policy, or
 *       switch the topic off.</li>
 *   <li>When the topic's route records message ids only after processing
 *       ({@code DuplicateMarking.AFTER_PROCESSING}), the id is left in the record header
 *       {@value MleKafkaConfig#PENDING_REPLAY_HEADER}; {@link MleKafkaReplay} records it once the
 *       listener succeeded.</li>
 * </ul>
 * Failures throw {@link SerializationException}; wrap this in Spring Kafka's
 * {@code ErrorHandlingDeserializer} to route poison records to a DLT instead of blocking the partition.
 */
public class MleDeserializer<T> implements Deserializer<T> {

    private Deserializer<T> delegate;
    private PayloadProtector protector;
    private boolean enabled = true;
    private boolean isKey;
    private boolean rejectTombstones;

    public MleDeserializer() {}

    public MleDeserializer(Deserializer<T> delegate, PayloadProtector protector) {
        this.delegate = Objects.requireNonNull(delegate, "delegate");
        this.protector = Objects.requireNonNull(protector, "protector");
    }

    @Override
    @SuppressWarnings("unchecked")
    public void configure(Map<String, ?> configs, boolean isKey) {
        this.isKey = isKey;
        if (protector == null) {
            protector = MleKafkaConfig.protector(configs);
        }
        if (delegate == null) {
            Object d = configs.get(isKey ? MleKafkaConfig.KEY_DESERIALIZER_DELEGATE : MleKafkaConfig.VALUE_DESERIALIZER_DELEGATE);
            delegate = d == null ? (Deserializer<T>) new ByteArrayDeserializer()
                    : (Deserializer<T>) MleKafkaConfig.newInstance(d, "deserializer delegate");
        }
        delegate.configure(configs, isKey);
        enabled = MleKafkaConfig.enabled(configs);
        rejectTombstones = "reject".equalsIgnoreCase(String.valueOf(configs.get(MleKafkaConfig.TOMBSTONES)).trim());
    }

    /** Rejects null values (tombstones), which carry no signature. For topics that are not compacted. */
    public void setRejectTombstones(boolean reject) {
        this.rejectTombstones = reject;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    @Override
    public T deserialize(String topic, byte[] data) {
        return delegate.deserialize(topic, unprotect(topic, null, data));
    }

    @Override
    public T deserialize(String topic, Headers headers, byte[] data) {
        return delegate.deserialize(topic, headers, unprotect(topic, headers, data));
    }

    private byte[] unprotect(String topic, Headers headers, byte[] data) {
        if (headers != null && !isKey) {
            headers.remove(MleKafkaConfig.PENDING_REPLAY_HEADER); // only we may set it, tombstones included
        }
        if (data == null) {
            if (rejectTombstones) {
                throw new SerializationException("Tombstone (null value) rejected on topic " + topic
                        + ": tombstones cannot be signed (" + MleKafkaConfig.TOMBSTONES + "=reject)");
            }
            return null;
        }
        boolean marked = false;
        if (headers != null) {
            Header h = headers.lastHeader(isKey ? MleKafkaConfig.KEY_HEADER : MleKafkaConfig.HEADER);
            marked = h != null && MleKafkaConfig.HEADER_VALUE.equals(new String(h.value(), StandardCharsets.US_ASCII));
        }
        Destination destination = Destination.kafkaTopic(topic);
        String text = (marked || looksAscii(data)) ? new String(data, StandardCharsets.US_ASCII) : null;
        if (marked || PayloadProtector.looksLikeJose(text)) {
            try {
                UnprotectedPayload result = protector.unprotectWithHeaders(destination, text);
                if (result.pendingMark() != null) {
                    if (headers != null) {
                        headers.add(MleKafkaConfig.PENDING_REPLAY_HEADER,
                                result.pendingMark().encode().getBytes(StandardCharsets.US_ASCII));
                    } else {
                        protector.confirmProcessed(result.pendingMark()); // nowhere to carry it: record now
                    }
                }
                return result.payload();
            } catch (RuntimeException e) {
                throw new SerializationException("Cannot verify/decrypt record from topic " + topic, e);
            }
        }
        // The switches only control outbound protection: clear records need an explicit OPTIONAL policy.
        if (protector.inboundPolicy(destination) == InboundPolicy.REQUIRED) {
            throw new SerializationException("Unprotected record rejected on topic " + topic
                    + " (inbound policy REQUIRED)");
        }
        return data;
    }

    private static boolean looksAscii(byte[] data) {
        for (byte b : data) {
            if (b < 0x21 || b > 0x7e) return false;
        }
        return data.length > 0;
    }

    @Override
    public void close() {
        if (delegate != null) delegate.close();
    }
}

package io.mle.kafka;

import io.mle.core.PayloadProtector;
import io.mle.core.route.Destination;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Objects;
import org.apache.kafka.common.header.Headers;
import org.apache.kafka.common.serialization.ByteArraySerializer;
import org.apache.kafka.common.serialization.Serializer;

/**
 * Serializer that wraps another serializer and turns its output into a JOSE compact string
 * (JWS inside JWE by default, as configured on the core {@link PayloadProtector}).
 *
 * <p>Why a serializer and not a {@code ProducerInterceptor}: Kafka catches and only logs exceptions
 * thrown by interceptors and then sends the original record, so a failed encryption would leak the
 * plaintext. A serializer failure aborts the send instead.
 *
 * <p>Each record is encrypted for its topic: the protector's routes pick the partner key
 * ({@code payments.request} to {@code payments-enc-...}, {@code ledger.*} to {@code ledger-enc-...}),
 * and a route can switch protection off for a topic. Unrouted topics use the default key.
 *
 * <p>Use it without Spring:
 * <pre>{@code
 * props.put(VALUE_SERIALIZER_CLASS_CONFIG, MleSerializer.class);
 * props.put(MleKafkaConfig.VALUE_SERIALIZER_DELEGATE, StringSerializer.class);
 * props.put(MleKafkaConfig.PROTECTOR, protector);
 * }</pre>
 * or construct it directly: {@code new KafkaProducer<>(props, keySer, new MleSerializer<>(new StringSerializer(), protector))}.
 */
public class MleSerializer<T> implements Serializer<T> {

    private Serializer<T> delegate;
    private PayloadProtector protector;
    private boolean enabled = true;
    private boolean isKey;

    /** For Kafka's reflective instantiation; configured through {@link #configure}. */
    public MleSerializer() {}

    public MleSerializer(Serializer<T> delegate, PayloadProtector protector) {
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
            Object d = configs.get(isKey ? MleKafkaConfig.KEY_SERIALIZER_DELEGATE : MleKafkaConfig.VALUE_SERIALIZER_DELEGATE);
            delegate = d == null ? (Serializer<T>) new ByteArraySerializer()
                    : (Serializer<T>) MleKafkaConfig.newInstance(d, "serializer delegate");
        }
        delegate.configure(configs, isKey);
        enabled = MleKafkaConfig.enabled(configs);
    }

    /** Runtime switch for this serializer only; the core protector switch also applies. */
    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    @Override
    public byte[] serialize(String topic, T data) {
        // No headers available: the value is still protected, the consumer detects it by its JOSE shape.
        return protect(topic, delegate.serialize(topic, data), null);
    }

    @Override
    public byte[] serialize(String topic, Headers headers, T data) {
        return protect(topic, delegate.serialize(topic, headers, data), headers);
    }

    private byte[] protect(String topic, byte[] plain, Headers headers) {
        String header = isKey ? MleKafkaConfig.KEY_HEADER : MleKafkaConfig.HEADER;
        if (headers != null) {
            headers.remove(header); // never trust a marker set by the caller
        }
        if (plain == null || !enabled) {
            return plain; // null = tombstone, keep it so log compaction still works
        }
        Destination destination = Destination.kafkaTopic(topic);
        if (!protector.isEnabled(destination)) {
            return plain;
        }
        byte[] out = protector.protect(destination, plain).getBytes(StandardCharsets.US_ASCII);
        if (headers != null) {
            headers.add(header, MleKafkaConfig.HEADER_VALUE.getBytes(StandardCharsets.US_ASCII));
        }
        return out;
    }

    @Override
    public void close() {
        if (delegate != null) delegate.close();
    }
}

package io.mle.kafka;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.mle.core.InboundPolicy;
import io.mle.core.PayloadProtector;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import org.apache.kafka.common.errors.SerializationException;
import org.apache.kafka.common.header.internals.RecordHeaders;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.apache.kafka.common.serialization.StringSerializer;
import org.junit.jupiter.api.Test;

class MleSerdeTest {

    final TestProtector protector = new TestProtector();

    MleSerializer<String> ser() {
        Map<String, Object> cfg = new HashMap<>();
        cfg.put(MleKafkaConfig.PROTECTOR, protector);
        cfg.put(MleKafkaConfig.VALUE_SERIALIZER_DELEGATE, StringSerializer.class.getName());
        MleSerializer<String> s = new MleSerializer<>();
        s.configure(cfg, false);
        return s;
    }

    MleDeserializer<String> de() {
        Map<String, Object> cfg = new HashMap<>();
        cfg.put(MleKafkaConfig.PROTECTOR, protector);
        cfg.put(MleKafkaConfig.VALUE_DESERIALIZER_DELEGATE, StringDeserializer.class);
        MleDeserializer<String> d = new MleDeserializer<>();
        d.configure(cfg, false);
        return d;
    }

    @Test
    void roundTripWithHeaderMarker() {
        RecordHeaders h = new RecordHeaders();
        byte[] wire = ser().serialize("t", h, "hello ünicode");
        String jose = new String(wire, StandardCharsets.US_ASCII);
        assertThat(PayloadProtector.looksLikeJose(jose)).isTrue();
        assertThat(jose).doesNotContain("hello");
        assertThat(h.lastHeader(MleKafkaConfig.HEADER)).isNotNull();
        assertThat(de().deserialize("t", h, wire)).isEqualTo("hello ünicode");
    }

    @Test
    void roundTripWithoutHeadersDetectsJoseShape() {
        byte[] wire = ser().serialize("t", "x");
        assertThat(de().deserialize("t", new RecordHeaders(), wire)).isEqualTo("x");
    }

    @Test
    void disabledSendsClearAndRequiredPolicyRejectsIt() {
        protector.enabled.set(false);
        RecordHeaders h = new RecordHeaders();
        byte[] wire = ser().serialize("t", h, "clear");
        assertThat(new String(wire, StandardCharsets.UTF_8)).isEqualTo("clear");
        assertThat(h.lastHeader(MleKafkaConfig.HEADER)).isNull();
        // consumer with protection on + REQUIRED rejects clear data
        protector.enabled.set(true);
        assertThatThrownBy(() -> de().deserialize("t", h, wire)).isInstanceOf(SerializationException.class);
        // OPTIONAL lets it through for rollout
        protector.policy = InboundPolicy.OPTIONAL;
        assertThat(de().deserialize("t", h, wire)).isEqualTo("clear");
    }

    @Test
    void perClientSwitchViaConfig() {
        Map<String, Object> cfg = new HashMap<>();
        cfg.put(MleKafkaConfig.PROTECTOR, protector);
        cfg.put(MleKafkaConfig.ENABLED, "false");
        MleSerializer<byte[]> s = new MleSerializer<>();
        s.configure(cfg, false);
        assertThat(s.serialize("t", new RecordHeaders(), "a".getBytes())).isEqualTo("a".getBytes());
    }

    @Test
    void protectedRecordsAreStillReadWhenSwitchedOff() {
        RecordHeaders h = new RecordHeaders();
        byte[] wire = ser().serialize("t", h, "secret");
        protector.enabled.set(false);
        assertThat(de().deserialize("t", h, wire)).isEqualTo("secret");
    }

    @Test
    void tamperedRecordIsRejected() {
        RecordHeaders h = new RecordHeaders();
        byte[] wire = ser().serialize("t", h, "secret");
        wire[wire.length - 3] = (byte) (wire[wire.length - 3] == 'A' ? 'B' : 'A');
        assertThatThrownBy(() -> de().deserialize("t", h, wire)).isInstanceOf(SerializationException.class);
    }

    @Test
    void spoofedMarkerOnClearDataIsRejected() {
        RecordHeaders h = new RecordHeaders();
        h.add(MleKafkaConfig.HEADER, "jose".getBytes());
        assertThatThrownBy(() -> de().deserialize("t", h, "plain".getBytes()))
                .isInstanceOf(SerializationException.class);
    }

    @Test
    void producerRemovesCallerSetMarker() {
        protector.enabled.set(false);
        RecordHeaders h = new RecordHeaders();
        h.add(MleKafkaConfig.HEADER, "jose".getBytes());
        ser().serialize("t", h, "x");
        assertThat(h.lastHeader(MleKafkaConfig.HEADER)).isNull();
    }

    @Test
    void tombstonesStayNull() {
        RecordHeaders h = new RecordHeaders();
        assertThat(ser().serialize("t", h, null)).isNull();
        assertThat(de().deserialize("t", h, (byte[]) null)).isNull();
    }
}

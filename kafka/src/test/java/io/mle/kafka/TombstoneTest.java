package io.mle.kafka;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.mle.core.PayloadProtector;
import io.mle.core.key.KeyProviders;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.apache.kafka.common.errors.SerializationException;
import org.apache.kafka.common.header.internals.RecordHeaders;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.junit.jupiter.api.Test;

class TombstoneTest {

    final PayloadProtector protector = PayloadProtector.builder().keyProvider(KeyProviders.generateForTesting()).build();

    @Test
    void tombstonesPassByDefaultButNeverCarryAForgedPendingMark() {
        MleDeserializer<String> in = new MleDeserializer<>(new StringDeserializer(), protector);
        RecordHeaders h = new RecordHeaders();
        h.add(MleKafkaConfig.PENDING_REPLAY_HEADER, "forged".getBytes(StandardCharsets.US_ASCII));
        assertThat(in.deserialize("orders", h, (byte[]) null)).isNull();
        assertThat(h.lastHeader(MleKafkaConfig.PENDING_REPLAY_HEADER)).isNull();
    }

    @Test
    void tombstonesCanBeRejected() {
        MleDeserializer<String> in = new MleDeserializer<>(new StringDeserializer(), protector);
        in.configure(Map.of(MleKafkaConfig.TOMBSTONES, "reject"), false);
        assertThatThrownBy(() -> in.deserialize("orders", new RecordHeaders(), (byte[]) null))
                .isInstanceOf(SerializationException.class).hasMessageContaining("Tombstone");
    }
}

package io.mle.kafka;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.mle.testing.VirtualThreads;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.apache.kafka.common.header.internals.RecordHeaders;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.apache.kafka.common.serialization.StringSerializer;
import org.junit.jupiter.api.Test;

/** One serializer/deserializer pair shared by many Java 21+ virtual threads (Docker-free). */
class VirtualThreadSerdeTest {

    @Test
    void sharedSerdeOnManyVirtualThreads() throws Exception {
        assumeTrue(VirtualThreads.available(), "virtual threads need Java 21+");
        TestProtector protector = new TestProtector();
        MleSerializer<String> ser = new MleSerializer<>();
        ser.configure(Map.of(MleKafkaConfig.PROTECTOR, protector,
                MleKafkaConfig.VALUE_SERIALIZER_DELEGATE, StringSerializer.class.getName()), false);
        MleDeserializer<String> de = new MleDeserializer<>();
        de.configure(Map.of(MleKafkaConfig.PROTECTOR, protector,
                MleKafkaConfig.VALUE_DESERIALIZER_DELEGATE, StringDeserializer.class), false);

        List<String> pinned = VirtualThreads.runAndReportPinning(() -> VirtualThreads.runConcurrently(200, () -> {
            String value = "payment-" + UUID.randomUUID();
            RecordHeaders h = new RecordHeaders();
            assertThat(de.deserialize("t", h, ser.serialize("t", h, value))).isEqualTo(value);
            return value;
        }));

        assertThat(pinned).isEmpty();
    }
}

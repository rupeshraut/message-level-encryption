package io.mle.kafka;

import static org.assertj.core.api.Assertions.assertThat;

import io.mle.kafka.spring.MleKafkaFactoryPostProcessor;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.apache.kafka.clients.consumer.ConsumerConfig;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.common.serialization.ByteArrayDeserializer;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.apache.kafka.common.serialization.StringSerializer;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.kafka.core.DefaultKafkaConsumerFactory;
import org.springframework.kafka.core.DefaultKafkaProducerFactory;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.kafka.support.serializer.ErrorHandlingDeserializer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.kafka.KafkaContainer;

/** Real broker test. Skipped when Docker is not available. */
@Testcontainers(disabledWithoutDocker = true)
class KafkaContainerIT {

    @Container
    static final KafkaContainer KAFKA = new KafkaContainer("apache/kafka:3.9.2");

    final TestProtector protector = new TestProtector();

    @Test
    void plainKafkaClientsWithoutSpring() throws Exception {
        String topic = "orders-" + UUID.randomUUID();
        Map<String, Object> p = Map.of(
                ProducerConfig.BOOTSTRAP_SERVERS_CONFIG, KAFKA.getBootstrapServers(),
                ProducerConfig.KEY_SERIALIZER_CLASS_CONFIG, StringSerializer.class,
                ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG, MleSerializer.class,
                MleKafkaConfig.VALUE_SERIALIZER_DELEGATE, StringSerializer.class,
                MleKafkaConfig.PROTECTOR, protector);
        try (var producer = new KafkaProducer<String, String>(p)) {
            producer.send(new ProducerRecord<>(topic, "k1", "{\"amount\":42}")).get();
        }

        // What is on the wire: JOSE, not the JSON.
        List<ConsumerRecord<String, byte[]>> raw = poll(topic, ByteArrayDeserializer.class, Map.of());
        assertThat(new String(raw.get(0).value())).doesNotContain("amount").matches("[\\w-]+(\\.[\\w-]*){4}");
        assertThat(raw.get(0).headers().lastHeader(MleKafkaConfig.HEADER)).isNotNull();

        // What the application sees.
        List<ConsumerRecord<String, String>> clear = poll(topic, MleDeserializer.class, Map.of(
                MleKafkaConfig.VALUE_DESERIALIZER_DELEGATE, StringDeserializer.class,
                MleKafkaConfig.PROTECTOR, protector));
        assertThat(clear.get(0).value()).isEqualTo("{\"amount\":42}");
        assertThat(clear.get(0).key()).isEqualTo("k1");
    }

    @Test
    void springKafkaFactoriesAreWrappedByThePostProcessor() throws Exception {
        String topic = "payments-" + UUID.randomUUID();
        DefaultListableBeanFactory bf = new DefaultListableBeanFactory();
        bf.registerSingleton("protector", protector);
        var bpp = new MleKafkaFactoryPostProcessor(bf.getBeanProvider(io.mle.core.PayloadProtector.class));

        var pf = new DefaultKafkaProducerFactory<String, String>(Map.of(
                ProducerConfig.BOOTSTRAP_SERVERS_CONFIG, KAFKA.getBootstrapServers(),
                ProducerConfig.KEY_SERIALIZER_CLASS_CONFIG, StringSerializer.class,
                ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG, StringSerializer.class));
        bpp.postProcessAfterInitialization(pf, "producerFactory");
        new KafkaTemplate<>(pf).send(topic, "k", "card=4111").get();
        pf.destroy();

        var cf = new DefaultKafkaConsumerFactory<String, String>(Map.of(
                ConsumerConfig.BOOTSTRAP_SERVERS_CONFIG, KAFKA.getBootstrapServers(),
                ConsumerConfig.GROUP_ID_CONFIG, "g-" + UUID.randomUUID(),
                ConsumerConfig.AUTO_OFFSET_RESET_CONFIG, "earliest",
                ConsumerConfig.KEY_DESERIALIZER_CLASS_CONFIG, StringDeserializer.class,
                ConsumerConfig.VALUE_DESERIALIZER_CLASS_CONFIG, ErrorHandlingDeserializer.class,
                ErrorHandlingDeserializer.VALUE_DESERIALIZER_CLASS, StringDeserializer.class));
        bpp.postProcessAfterInitialization(cf, "consumerFactory");
        try (var consumer = cf.createConsumer()) {
            consumer.subscribe(List.of(topic));
            List<String> values = new ArrayList<>();
            long end = System.currentTimeMillis() + 20_000;
            while (values.isEmpty() && System.currentTimeMillis() < end) {
                consumer.poll(Duration.ofMillis(500)).forEach(r -> values.add(r.value()));
            }
            assertThat(values).containsExactly("card=4111");
        }

        List<ConsumerRecord<String, byte[]>> raw = poll(topic, ByteArrayDeserializer.class, Map.of());
        assertThat(new String(raw.get(0).value())).doesNotContain("4111");
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private static <V> List<ConsumerRecord<String, V>> poll(String topic, Class<?> valueDeser, Map<String, Object> extra) {
        Map<String, Object> c = new java.util.HashMap<>(extra);
        c.put(ConsumerConfig.BOOTSTRAP_SERVERS_CONFIG, KAFKA.getBootstrapServers());
        c.put(ConsumerConfig.GROUP_ID_CONFIG, "g-" + UUID.randomUUID());
        c.put(ConsumerConfig.AUTO_OFFSET_RESET_CONFIG, "earliest");
        c.put(ConsumerConfig.KEY_DESERIALIZER_CLASS_CONFIG, StringDeserializer.class);
        c.put(ConsumerConfig.VALUE_DESERIALIZER_CLASS_CONFIG, valueDeser);
        List<ConsumerRecord<String, V>> out = new ArrayList<>();
        try (KafkaConsumer consumer = new KafkaConsumer(c)) {
            consumer.subscribe(List.of(topic));
            long end = System.currentTimeMillis() + 20_000;
            while (out.isEmpty() && System.currentTimeMillis() < end) {
                consumer.poll(Duration.ofMillis(500)).forEach(r -> out.add((ConsumerRecord<String, V>) r));
            }
        }
        assertThat(out).isNotEmpty();
        return out;
    }
}

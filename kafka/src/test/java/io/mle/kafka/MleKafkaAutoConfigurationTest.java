package io.mle.kafka;

import static org.assertj.core.api.Assertions.assertThat;

import io.mle.core.PayloadProtector;
import io.mle.kafka.spring.MleKafkaAutoConfiguration;
import java.util.Map;
import org.apache.kafka.clients.consumer.ConsumerConfig;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.apache.kafka.common.serialization.StringSerializer;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.kafka.core.DefaultKafkaConsumerFactory;
import org.springframework.kafka.core.DefaultKafkaProducerFactory;

class MleKafkaAutoConfigurationTest {

    final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(MleKafkaAutoConfiguration.class))
            .withBean(PayloadProtector.class, TestProtector::new)
            .withBean("producerFactory", DefaultKafkaProducerFactory.class, () -> new DefaultKafkaProducerFactory<>(Map.of(
                    ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG, StringSerializer.class)))
            .withBean("consumerFactory", DefaultKafkaConsumerFactory.class, () -> new DefaultKafkaConsumerFactory<>(Map.of(
                    ConsumerConfig.VALUE_DESERIALIZER_CLASS_CONFIG, StringDeserializer.class)));

    @Test
    void wrapsFactories() {
        runner.run(ctx -> {
            Map<String, Object> p = ctx.getBean(DefaultKafkaProducerFactory.class).getConfigurationProperties();
            assertThat(p.get(ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG)).isEqualTo(MleSerializer.class);
            assertThat(p.get(MleKafkaConfig.VALUE_SERIALIZER_DELEGATE)).isEqualTo(StringSerializer.class);
            assertThat(p.get(MleKafkaConfig.PROTECTOR)).isInstanceOf(PayloadProtector.class);
            Map<String, Object> c = ctx.getBean(DefaultKafkaConsumerFactory.class).getConfigurationProperties();
            assertThat(c.get(ConsumerConfig.VALUE_DESERIALIZER_CLASS_CONFIG)).isEqualTo(MleDeserializer.class);
        });
    }

    @Test
    void canBeSwitchedOff() {
        runner.withPropertyValues("mle.kafka.enabled=false").run(ctx -> assertThat(
                ctx.getBean(DefaultKafkaProducerFactory.class).getConfigurationProperties()
                        .get(ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG)).isEqualTo(StringSerializer.class));
    }
}

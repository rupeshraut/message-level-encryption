package io.mle.kafka.spring;

import io.mle.core.PayloadProtector;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.kafka.core.DefaultKafkaProducerFactory;

/**
 * Spring Boot auto-configuration: when a {@link PayloadProtector} bean exists, the value
 * (de)serializers of Spring Kafka factories are wrapped. Turn off with {@code mle.kafka.enabled=false}.
 * Without Spring Boot, register {@link MleKafkaFactoryPostProcessor} as a static @Bean yourself.
 */
@AutoConfiguration(afterName = "io.mle.spring.MleAutoConfiguration")
@ConditionalOnClass({DefaultKafkaProducerFactory.class, PayloadProtector.class})
@ConditionalOnBean(PayloadProtector.class)
@ConditionalOnProperty(prefix = "mle.kafka", name = "enabled", havingValue = "true", matchIfMissing = true)
public class MleKafkaAutoConfiguration {

    @Bean
    static MleKafkaFactoryPostProcessor mleKafkaFactoryPostProcessor(ObjectProvider<PayloadProtector> protector) {
        return new MleKafkaFactoryPostProcessor(protector);
    }
}

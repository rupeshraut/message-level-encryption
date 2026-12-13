package io.mle.jms.spring;

import io.mle.core.PayloadProtector;
import jakarta.jms.ConnectionFactory;
import java.util.HashSet;
import java.util.Set;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;

/**
 * Spring Boot auto-configuration for JMS (IBM MQ, Solace). Wraps ConnectionFactory beans when a
 * {@link PayloadProtector} bean exists. Properties:
 * <ul>
 *   <li>{@code mle.mq.enabled} (default true) - register the wrapper at all</li>
 *   <li>{@code mle.mq.connection-factory-beans} - comma list of bean names to wrap (default: all)</li>
 * </ul>
 */
@AutoConfiguration(afterName = "io.mle.spring.MleAutoConfiguration")
@ConditionalOnClass({ConnectionFactory.class, PayloadProtector.class, org.springframework.jms.connection.SingleConnectionFactory.class})
@ConditionalOnBean(PayloadProtector.class)
@ConditionalOnProperty(prefix = "mle.mq", name = "enabled", havingValue = "true", matchIfMissing = true)
public class MleJmsAutoConfiguration {

    @Bean
    static MleJmsConnectionFactoryPostProcessor mleJmsConnectionFactoryPostProcessor(
            ObjectProvider<PayloadProtector> protector, Environment env) {
        String[] names = env.getProperty("mle.mq.connection-factory-beans", String[].class, new String[0]);
        Set<String> set = new HashSet<>();
        for (String n : names) {
            if (!n.isBlank()) set.add(n.trim());
        }
        return new MleJmsConnectionFactoryPostProcessor(protector, set);
    }
}

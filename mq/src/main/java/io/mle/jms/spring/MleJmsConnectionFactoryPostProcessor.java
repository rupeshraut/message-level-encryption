package io.mle.jms.spring;

import io.mle.core.PayloadProtector;
import io.mle.jms.MleConnectionFactories;
import jakarta.jms.ConnectionFactory;
import java.util.Set;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.jms.connection.DelegatingConnectionFactory;
import org.springframework.jms.connection.SingleConnectionFactory;

/**
 * Wraps JMS {@link ConnectionFactory} beans (IBM MQ, Solace, ...) with
 * {@link MleConnectionFactories#wrap}. A Spring caching/delegating factory whose target is already
 * wrapped is left alone, so messages are never protected twice.
 */
public class MleJmsConnectionFactoryPostProcessor implements BeanPostProcessor {

    private final ObjectProvider<PayloadProtector> protector;
    private final Set<String> beanNames;

    /** @param beanNames bean names to wrap; empty means every ConnectionFactory bean */
    public MleJmsConnectionFactoryPostProcessor(ObjectProvider<PayloadProtector> protector, Set<String> beanNames) {
        this.protector = protector;
        this.beanNames = beanNames == null ? Set.of() : Set.copyOf(beanNames);
    }

    @Override
    public Object postProcessAfterInitialization(Object bean, String beanName) {
        if (!(bean instanceof ConnectionFactory cf) || MleConnectionFactories.isWrapped(bean)) {
            return bean;
        }
        if (!beanNames.isEmpty() && !beanNames.contains(beanName)) {
            return bean;
        }
        if (targetIsWrapped(cf)) {
            return bean;
        }
        PayloadProtector p = protector.getIfAvailable();
        return p == null ? bean : MleConnectionFactories.wrap(cf, p);
    }

    private static boolean targetIsWrapped(ConnectionFactory cf) {
        ConnectionFactory target = null;
        if (cf instanceof SingleConnectionFactory s) {
            target = s.getTargetConnectionFactory();
        } else if (cf instanceof DelegatingConnectionFactory d) {
            target = d.getTargetConnectionFactory();
        }
        return target != null && MleConnectionFactories.isWrapped(target);
    }
}

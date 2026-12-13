package io.mle.jms;

import static org.assertj.core.api.Assertions.assertThat;

import io.mle.core.PayloadProtector;
import io.mle.jms.spring.MleJmsAutoConfiguration;
import jakarta.jms.ConnectionFactory;
import jakarta.jms.TextMessage;
import org.apache.activemq.artemis.core.config.impl.ConfigurationImpl;
import org.apache.activemq.artemis.core.server.embedded.EmbeddedActiveMQ;
import org.apache.activemq.artemis.jms.client.ActiveMQConnectionFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.jms.connection.CachingConnectionFactory;
import org.springframework.jms.core.JmsTemplate;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

class MleJmsAutoConfigurationTest {

    static EmbeddedActiveMQ broker;

    @BeforeAll
    static void start() throws Exception {
        broker = new EmbeddedActiveMQ();
        broker.setConfiguration(new ConfigurationImpl().setPersistenceEnabled(false).setSecurityEnabled(false)
                .addAcceptorConfiguration("in-vm", "vm://1"));
        broker.start();
    }

    @AfterAll
    static void stop() throws Exception {
        broker.stop();
    }

    final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(MleJmsAutoConfiguration.class))
            .withBean(PayloadProtector.class, TestProtector::new)
            .withBean("vendorConnectionFactory", ConnectionFactory.class, () -> new ActiveMQConnectionFactory("vm://1"));

    @Test
    void wrapsConnectionFactoryAndJmsTemplateRoundTrips() {
        runner.run(ctx -> {
            ConnectionFactory cf = ctx.getBean("vendorConnectionFactory", ConnectionFactory.class);
            assertThat(MleConnectionFactories.isWrapped(cf)).isTrue();

            JmsTemplate template = new JmsTemplate(new CachingConnectionFactory(cf));
            template.setReceiveTimeout(5000);
            template.convertAndSend("spring.q", "via JmsTemplate");
            assertThat(template.receiveAndConvert("spring.q")).isEqualTo("via JmsTemplate");

            template.convertAndSend("spring.q", "check wire");
            JmsTemplate raw = new JmsTemplate((ConnectionFactory) MleConnectionFactories.unwrap(cf));
            raw.setReceiveTimeout(5000);
            TextMessage onWire = (TextMessage) raw.receive("spring.q");
            assertThat(PayloadProtector.looksLikeJose(onWire.getText())).isTrue();
        });
    }

    @Test
    void cachingFactoryOverWrappedBeanIsNotWrappedAgain() {
        runner.withUserConfiguration(CachingConfig.class).run(ctx -> {
            assertThat(MleConnectionFactories.isWrapped(ctx.getBean("vendorConnectionFactory"))).isTrue();
            Object caching = ctx.getBean("jmsConnectionFactory");
            assertThat(caching).isInstanceOf(CachingConnectionFactory.class); // left alone: target already wrapped
            JmsTemplate template = new JmsTemplate((ConnectionFactory) caching);
            template.setReceiveTimeout(5000);
            template.convertAndSend("spring.q2", "once");
            assertThat(template.receiveAndConvert("spring.q2")).isEqualTo("once");
        });
    }

    @Configuration(proxyBeanMethods = false)
    static class CachingConfig {
        @Bean
        CachingConnectionFactory jmsConnectionFactory(@Qualifier("vendorConnectionFactory") ConnectionFactory cf) {
            return new CachingConnectionFactory(cf);
        }
    }

    @Test
    void canBeSwitchedOff() {
        runner.withPropertyValues("mle.mq.enabled=false").run(ctx -> assertThat(
                MleConnectionFactories.isWrapped(ctx.getBean("vendorConnectionFactory"))).isFalse());
    }
}

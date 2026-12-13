package io.mle.rest;

import io.mle.core.InboundPolicy;
import io.mle.core.PayloadProtector;
import io.mle.core.key.KeyProvider;
import io.mle.core.key.KeyProviders;
import io.mle.spring.MleAutoConfiguration;
import io.mle.rest.autoconfigure.MleRestAutoConfiguration;
import io.mle.rest.spring.MleClientHttpRequestInterceptor;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.web.servlet.FilterRegistrationBean;

import static org.assertj.core.api.Assertions.assertThat;

class MleRestAutoConfigurationTest {

    private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(MleRestAutoConfiguration.class));

    private final PayloadProtector protector = new TestProtectors(InboundPolicy.REQUIRED).server;

    @Test
    void registersFilterAndInterceptorWhenProtectorPresent() {
        runner.withBean(PayloadProtector.class, () -> protector).run(ctx -> {
            assertThat(ctx).hasSingleBean(MleClientHttpRequestInterceptor.class);
            assertThat(ctx).hasBean("mleServletFilterRegistration");
            FilterRegistrationBean<?> reg = ctx.getBean("mleServletFilterRegistration", FilterRegistrationBean.class);
            assertThat(reg.getUrlPatterns()).containsExactly("/*");
        });
    }

    @Test
    void disabledByProperty() {
        runner.withBean(PayloadProtector.class, () -> protector)
              .withPropertyValues("mle.rest.enabled=false").run(ctx -> {
            assertThat(ctx).doesNotHaveBean(MleClientHttpRequestInterceptor.class);
            assertThat(ctx).doesNotHaveBean("mleServletFilterRegistration");
        });
    }

    @Test
    void serverSideCanBeTurnedOffAlone() {
        runner.withBean(PayloadProtector.class, () -> protector)
              .withPropertyValues("mle.rest.server.enabled=false").run(ctx -> {
            assertThat(ctx).hasSingleBean(MleClientHttpRequestInterceptor.class);
            assertThat(ctx).doesNotHaveBean("mleServletFilterRegistration");
        });
    }

    @Test
    void backsOffWithoutProtector() {
        runner.run(ctx -> assertThat(ctx).doesNotHaveBean(MleRestSettings.class));
    }

    @Test
    void picksUpProtectorFromSpringModuleRegardlessOfListingOrder() {
        new WebApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(MleRestAutoConfiguration.class, MleAutoConfiguration.class))
                .withBean(KeyProvider.class, KeyProviders::generateForTesting)
                .run(ctx -> {
                    assertThat(ctx).hasSingleBean(PayloadProtector.class);
                    assertThat(ctx).hasSingleBean(MleClientHttpRequestInterceptor.class);
                    assertThat(ctx).hasBean("mleServletFilterRegistration");
                });
    }
}

package io.mle.rest.autoconfigure;

import io.mle.core.PayloadProtector;
import io.mle.rest.MleRestSettings;
import io.mle.rest.servlet.MleServletFilter;
import io.mle.rest.spring.MleClientHttpRequestInterceptor;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Spring Boot auto-configuration for the REST module. Active when a {@link PayloadProtector} bean
 * exists (from the optional :spring module's MleAutoConfiguration, or defined by the app) and {@code mle.rest.enabled}
 * is not false.
 */
@AutoConfiguration(afterName = "io.mle.spring.MleAutoConfiguration")
@ConditionalOnClass(PayloadProtector.class)
@ConditionalOnBean(PayloadProtector.class)
@ConditionalOnProperty(prefix = "mle.rest", name = "enabled", havingValue = "true", matchIfMissing = true)
@EnableConfigurationProperties(MleRestProperties.class)
public class MleRestAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public MleRestSettings mleRestSettings(MleRestProperties properties) {
        return MleRestSettings.builder()
                .enabled(properties::isEnabled)
                .encryptResponses(properties.getServer().isEncryptResponses())
                .excludedPaths(properties.getServer().getExcludedPaths())
                .envelopeField(properties.getEnvelopeField())
                .build();
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    @ConditionalOnClass(name = "jakarta.servlet.Filter")
    @ConditionalOnProperty(prefix = "mle.rest.server", name = "enabled", havingValue = "true", matchIfMissing = true)
    static class ServerConfiguration {
        @Bean
        @ConditionalOnMissingBean(name = "mleServletFilterRegistration")
        FilterRegistrationBean<MleServletFilter> mleServletFilterRegistration(
                PayloadProtector protector, MleRestSettings settings, MleRestProperties properties) {
            FilterRegistrationBean<MleServletFilter> reg =
                    new FilterRegistrationBean<>(new MleServletFilter(protector, settings));
            reg.setName("mleServletFilter");
            reg.setUrlPatterns(properties.getServer().getUrlPatterns());
            reg.setOrder(properties.getServer().getOrder());
            return reg;
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.http.client.ClientHttpRequestInterceptor")
    @ConditionalOnProperty(prefix = "mle.rest.client", name = "enabled", havingValue = "true", matchIfMissing = true)
    static class ClientConfiguration {
        @Bean
        @ConditionalOnMissingBean
        MleClientHttpRequestInterceptor mleClientHttpRequestInterceptor(PayloadProtector protector,
                                                                         MleRestSettings settings) {
            return new MleClientHttpRequestInterceptor(protector, settings);
        }
    }
}

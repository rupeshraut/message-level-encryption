package io.mle.spring;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import io.mle.core.InMemoryReplayCache;
import io.mle.core.MleSwitch;
import io.mle.core.ReplayCache;
import io.mle.core.PayloadProtector;
import io.mle.core.key.JwkSetKeyProvider;
import io.mle.core.key.KeyProvider;
import io.mle.core.key.KeyProviders;
import io.mle.core.key.vault.VaultAuth;
import io.mle.core.key.vault.VaultKeyProvider;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.text.ParseException;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.Resource;

/**
 * Creates a {@link KeyProvider} from {@code mle.keys.*}, an {@link MleSwitch} from {@code mle.enabled},
 * and a {@link PayloadProtector}. Each bean backs off when the application defines its own.
 * The protector is only created when a {@code KeyProvider} exists (from properties or the app).
 */
@AutoConfiguration
@EnableConfigurationProperties(MleProperties.class)
public class MleAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public MleSwitch mleSwitch(MleProperties properties) {
        return new MleSwitch(properties.isEnabled());
    }

    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnBean(KeyProvider.class)
    public PayloadProtector payloadProtector(MleProperties properties, KeyProvider keyProvider, MleSwitch mleSwitch,
                                             ObjectProvider<ReplayCache> replayCache) {
        MleProperties.Replay replay = properties.getReplay();
        PayloadProtector.Builder builder = PayloadProtector.builder()
                .maxMessageAge(replay.getMaxAge())
                .clockSkew(replay.getClockSkew())
                .keyProvider(keyProvider)
                .mode(properties.getMode())
                .inboundPolicy(properties.getInboundPolicy())
                .enabledWhen(mleSwitch)
                .encryptionMethod(EncryptionMethod.parse(properties.getEncryptionMethod()));
        if (replay.isDetectDuplicates()) {
            builder.replayCache(replayCache.getIfAvailable(InMemoryReplayCache::new));
        }
        if (hasText(properties.getJwsAlgorithm())) {
            builder.jwsAlgorithm(JWSAlgorithm.parse(properties.getJwsAlgorithm()));
        }
        if (hasText(properties.getJweAlgorithm())) {
            builder.jweAlgorithm(JWEAlgorithm.parse(properties.getJweAlgorithm()));
        }
        return builder.build();
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnMissingBean(KeyProvider.class)
    @ConditionalOnProperty(prefix = "mle.keys", name = {"own-jwks", "peer-jwks"})
    static class JwksKeys {

        @Bean
        KeyProvider mleKeyProvider(MleProperties properties) {
            MleProperties.Keys keys = properties.getKeys();
            return JwkSetKeyProvider.builder()
                    .ownKeys(parse(read(keys.getOwnJwks())))
                    .peerKeys(parse(read(keys.getPeerJwks())))
                    .signingKeyId(keys.getSigningKeyId())
                    .encryptionKeyId(keys.getEncryptionKeyId())
                    .build();
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnMissingBean(KeyProvider.class)
    @ConditionalOnProperty(prefix = "mle.keys", name = {"key-store.location", "trust-store.location"})
    static class KeyStoreKeys {

        @Bean
        KeyProvider mleKeyProvider(MleProperties properties) {
            MleProperties.Keys keys = properties.getKeys();
            MleProperties.Store ks = keys.getKeyStore();
            MleProperties.Store ts = keys.getTrustStore();
            String keyPassword = hasText(ks.getKeyPassword()) ? ks.getKeyPassword() : ks.getPassword();
            return KeyProviders.fromKeyStore(load(ks), chars(keyPassword), load(ts),
                    keys.getSigningKeyId(), keys.getEncryptionKeyId());
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnMissingBean(KeyProvider.class)
    @ConditionalOnProperty(prefix = "mle.keys.vault", name = {"address", "secret-path"})
    static class VaultKeys {

        @Bean
        KeyProvider mleKeyProvider(MleProperties properties) {
            MleProperties.Keys keys = properties.getKeys();
            MleProperties.Vault v = keys.getVault();
            VaultAuth auth;
            if (hasText(v.getToken())) {
                auth = VaultAuth.token(v.getToken());
            } else if (hasText(v.getRoleId()) && hasText(v.getSecretId())) {
                auth = VaultAuth.appRole(v.getRoleId(), v.getSecretId(), v.getAppRoleMount());
            } else {
                throw new IllegalStateException("Set mle.keys.vault.token, or mle.keys.vault.role-id and secret-id");
            }
            return VaultKeyProvider.builder()
                    .address(v.getAddress())
                    .auth(auth)
                    .namespace(v.getNamespace())
                    .mount(v.getMount())
                    .kvVersion(v.getKvVersion())
                    .secretPath(v.getSecretPath())
                    .peerSecretPath(hasText(v.getPeerSecretPath()) ? v.getPeerSecretPath() : null)
                    .ownKeysField(v.getOwnKeysField())
                    .peerKeysField(v.getPeerKeysField())
                    .refreshInterval(v.getRefreshInterval())
                    .signingKeyId(keys.getSigningKeyId())
                    .encryptionKeyId(keys.getEncryptionKeyId())
                    .build();
        }
    }

    private static KeyStore load(MleProperties.Store store) {
        try (InputStream in = store.getLocation().getInputStream()) {
            return KeyProviders.loadKeyStore(in, store.getType(), chars(store.getPassword()));
        } catch (IOException e) {
            throw new IllegalStateException("Cannot read key store " + store.getLocation() + ": " + e.getMessage(), e);
        }
    }

    private static String read(Resource resource) {
        try {
            return resource.getContentAsString(StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException("Cannot read JWKS " + resource + ": " + e.getMessage(), e);
        }
    }

    private static JWKSet parse(String json) {
        try {
            return JWKSet.parse(json);
        } catch (ParseException e) {
            throw new IllegalStateException("Invalid JWKS: " + e.getMessage(), e);
        }
    }

    private static char[] chars(String s) {
        return s == null ? null : s.toCharArray();
    }

    private static boolean hasText(String s) {
        return s != null && !s.isBlank();
    }
}

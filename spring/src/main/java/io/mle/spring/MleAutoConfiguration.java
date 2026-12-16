package io.mle.spring;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import io.mle.core.InMemoryReplayCache;
import io.mle.core.JdbcReplayCache;
import io.mle.core.SetIfAbsentReplayCache;
import io.mle.core.MleSwitch;
import io.mle.core.ReplayCache;
import io.mle.core.PayloadProtector;
import io.mle.core.key.JwkSetKeyProvider;
import io.mle.core.key.KeyProvider;
import io.mle.core.key.KeyProviders;
import io.mle.core.key.hsm.HsmKeyProvider;
import io.mle.core.key.vault.VaultAuth;
import io.mle.core.key.vault.VaultKeyProvider;
import io.mle.core.route.Destination;
import io.mle.core.route.Route;
import io.mle.core.route.Routes;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.text.ParseException;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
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

    /** Routes from mle.routes and mle.reply. Define your own Routes bean to build them in code. */
    @Bean
    @ConditionalOnMissingBean
    public Routes mleRoutes(MleProperties properties) {
        return routes(properties);
    }

    static Routes routes(MleProperties properties) {
        Routes.Builder b = Routes.builder().deriveReplyKeys(properties.getReply().isDeriveFromSignerKid());
        int i = 0;
        for (MleProperties.RouteSpec spec : properties.getRoutes()) {
            Route route = route(spec.getMatch(), i++).encryptTo(spec.getEncryptTo())
                    .acceptFrom(spec.getAcceptFrom() == null ? java.util.List.of() : spec.getAcceptFrom())
                    .enabled(spec.isEnabled())
                    .inboundPolicy(spec.getInboundPolicy())
                    .maxMessageAge(spec.getMaxMessageAge())
                    .detectDuplicates(spec.getDetectDuplicates())
                    .duplicateMarking(spec.getDuplicateMarking())
                    .bindDestination(spec.getBindDestination());
            b.route(route);
        }
        for (MleProperties.ReplyKey k : properties.getReply().getKeys()) {
            if (!hasText(k.getSigner()) || !hasText(k.getEncryptTo())) {
                throw new IllegalStateException("mle.reply.keys entries need both signer and encrypt-to");
            }
            b.replyKey(k.getSigner().trim(), k.getEncryptTo().trim());
        }
        return b.build();
    }

    private static Route route(MleProperties.Match m, int index) {
        java.util.List<Route> set = new java.util.ArrayList<>();
        if (hasText(m.getKafkaTopic())) set.add(Route.of(Destination.Kind.KAFKA_TOPIC, m.getKafkaTopic().trim()));
        if (hasText(m.getJmsQueue())) set.add(Route.of(Destination.Kind.JMS_QUEUE, m.getJmsQueue().trim()));
        if (hasText(m.getJmsTopic())) set.add(Route.of(Destination.Kind.JMS_TOPIC, m.getJmsTopic().trim()));
        if (hasText(m.getUrl())) set.add(Route.of(Destination.Kind.HTTP_URL, m.getUrl().trim()));
        if (hasText(m.getPath())) set.add(Route.of(Destination.Kind.HTTP_PATH, m.getPath().trim()));
        if (set.size() != 1) {
            throw new IllegalStateException("mle.routes[" + index + "].match needs exactly one of kafka-topic, "
                    + "jms-queue, jms-topic, url or path; found " + set.size());
        }
        return set.get(0);
    }

    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnBean(KeyProvider.class)
    public PayloadProtector payloadProtector(MleProperties properties, KeyProvider keyProvider, MleSwitch mleSwitch,
                                             ObjectProvider<ReplayCache> replayCache, ObjectProvider<Routes> routes) {
        MleProperties.Replay replay = properties.getReplay();
        Routes routeTable = routes.getIfAvailable(() -> routes(properties));
        PayloadProtector.Builder builder = PayloadProtector.builder()
                .routes(routeTable)
                .maxMessageAge(replay.getMaxAge())
                .clockSkew(replay.getClockSkew())
                .keyProvider(keyProvider)
                .mode(properties.getMode())
                .inboundPolicy(properties.getInboundPolicy())
                .enabledWhen(mleSwitch)
                .requireBinding(properties.isRequireBinding())
                .bindDestination(properties.isBindDestination())
                .encryptionMethod(EncryptionMethod.parse(properties.getEncryptionMethod()));
        boolean routeWantsDuplicates = routeTable.routes().stream()
                .anyMatch(r -> Boolean.TRUE.equals(r.detectDuplicatesOverride()));
        if (replay.isDetectDuplicates() || routeWantsDuplicates) {
            builder.replayCache(replayCache.getIfAvailable(InMemoryReplayCache::new))
                    .detectDuplicates(replay.isDetectDuplicates())
                    .duplicateRetention(replay.getDuplicateRetention())
                    .duplicateMarking(replay.getDuplicateMarking());
        }
        MleProperties.AllowedAlgorithms allowed = properties.getAllowedAlgorithms();
        if (!allowed.getJws().isEmpty()) {
            builder.allowedJwsAlgorithms(allowed.getJws().stream().map(a -> JWSAlgorithm.parse(a.trim()))
                    .collect(java.util.stream.Collectors.toSet()));
        }
        if (!allowed.getJwe().isEmpty()) {
            builder.allowedJweAlgorithms(allowed.getJwe().stream().map(a -> JWEAlgorithm.parse(a.trim()))
                    .collect(java.util.stream.Collectors.toSet()));
        }
        if (!allowed.getEnc().isEmpty()) {
            builder.allowedEncryptionMethods(allowed.getEnc().stream().map(a -> EncryptionMethod.parse(a.trim()))
                    .collect(java.util.stream.Collectors.toSet()));
        }
        if (properties.getStrictRoutes() != null) {
            builder.strictRoutes(properties.getStrictRoutes());
        }
        if (hasText(properties.getJwsAlgorithm())) {
            builder.jwsAlgorithm(JWSAlgorithm.parse(properties.getJwsAlgorithm()));
        }
        if (hasText(properties.getJweAlgorithm())) {
            builder.jweAlgorithm(JWEAlgorithm.parse(properties.getJweAlgorithm()));
        }
        return builder.build();
    }

    /** Shared message id store on the app's DataSource (mle.replay.store=jdbc). */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnMissingBean(ReplayCache.class)
    @ConditionalOnProperty(prefix = "mle.replay", name = "store", havingValue = "jdbc")
    static class JdbcReplay {

        @Bean
        ReplayCache mleReplayCache(MleProperties properties, ObjectProvider<javax.sql.DataSource> dataSource) {
            javax.sql.DataSource ds = dataSource.getIfAvailable();
            if (ds == null) {
                throw new IllegalStateException("mle.replay.store=jdbc needs a DataSource bean");
            }
            MleProperties.Replay.Jdbc jdbc = properties.getReplay().getJdbc();
            JdbcReplayCache cache = new JdbcReplayCache(ds, jdbc.getTable(), java.time.Clock.systemUTC(), 1_000);
            if (jdbc.isInitializeSchema()) {
                cache.createTableIfMissing();
            }
            return cache;
        }
    }

    /** Shared message id store on Redis (mle.replay.store=redis), through the app's StringRedisTemplate. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.data.redis.core.StringRedisTemplate")
    @ConditionalOnMissingBean(ReplayCache.class)
    @ConditionalOnProperty(prefix = "mle.replay", name = "store", havingValue = "redis")
    static class RedisReplay {

        @Bean
        ReplayCache mleReplayCache(MleProperties properties,
                                   ObjectProvider<org.springframework.data.redis.core.StringRedisTemplate> redis) {
            org.springframework.data.redis.core.StringRedisTemplate template = redis.getIfAvailable();
            if (template == null) {
                throw new IllegalStateException("mle.replay.store=redis needs a StringRedisTemplate bean");
            }
            return new SetIfAbsentReplayCache(
                    (key, ttl) -> Boolean.TRUE.equals(template.opsForValue().setIfAbsent(key, "1", ttl)),
                    key -> Boolean.TRUE.equals(template.hasKey(key)),
                    properties.getReplay().getRedis().getKeyPrefix(), java.time.Clock.systemUTC());
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnMissingBean(KeyProvider.class)
    @ConditionalOnProperty(prefix = "mle.keys", name = {"own-jwks", "peer-jwks"})
    @ConditionalOnBooleanProperty(name = "mle.keys.hsm.enabled", havingValue = false, matchIfMissing = true)
    static class JwksKeys {

        @Bean
        KeyProvider mleKeyProvider(MleProperties properties) {
            MleProperties.Keys keys = properties.getKeys();
            return JwkSetKeyProvider.builder()
                    .ownKeys(parse(read(keys.getOwnJwks())))
                    .peerKeys(parse(read(keys.getPeerJwks())))
                    .signingKeyId(keys.getSigningKeyId())
                    .encryptionKeyId(keys.getEncryptionKeyId())
                    .peerKeyPolicy(peerKeyPolicy(keys))
                    .build();
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnMissingBean(KeyProvider.class)
    @ConditionalOnProperty(prefix = "mle.keys", name = {"key-store.location", "trust-store.location"})
    @ConditionalOnBooleanProperty(name = "mle.keys.hsm.enabled", havingValue = false, matchIfMissing = true)
    static class KeyStoreKeys {

        @Bean
        KeyProvider mleKeyProvider(MleProperties properties) {
            MleProperties.Keys keys = properties.getKeys();
            MleProperties.Store ks = keys.getKeyStore();
            MleProperties.Store ts = keys.getTrustStore();
            String keyPassword = hasText(ks.getKeyPassword()) ? ks.getKeyPassword() : ks.getPassword();
            return KeyProviders.fromKeyStore(load(ks), chars(keyPassword), load(ts),
                    keys.getSigningKeyId(), keys.getEncryptionKeyId(), peerKeyPolicy(keys));
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnMissingBean(KeyProvider.class)
    @ConditionalOnProperty(prefix = "mle.keys.vault", name = {"address", "secret-path"})
    @ConditionalOnBooleanProperty(name = "mle.keys.hsm.enabled", havingValue = false, matchIfMissing = true)
    static class VaultKeys {

        @Bean
        KeyProvider mleKeyProvider(MleProperties properties) {
            MleProperties.Keys keys = properties.getKeys();
            return builder(keys.getVault())
                    .signingKeyId(keys.getSigningKeyId())
                    .encryptionKeyId(keys.getEncryptionKeyId())
                    .peerKeyPolicy(peerKeyPolicy(keys))
                    .build();
        }

        static VaultKeyProvider.Builder builder(MleProperties.Vault v) {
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
                    .maxStaleness(v.getMaxStaleness())
                    .allowInsecure(v.isAllowInsecure());
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnMissingBean(KeyProvider.class)
    @ConditionalOnBooleanProperty(name = "mle.keys.hsm.enabled")
    static class HsmKeys {

        @Bean
        KeyProvider mleKeyProvider(MleProperties properties) {
            MleProperties.Keys keys = properties.getKeys();
            MleProperties.Hsm h = keys.getHsm();
            HsmKeyProvider.Builder b = HsmKeyProvider.builder()
                    .keyStoreType(h.getKeyStoreType())
                    .pin(chars(h.getPin()))
                    .keyIds(h.getKeyIds())
                    .oaepMode(h.getOaepMode())
                    .signingKeyId(keys.getSigningKeyId())
                    .encryptionKeyId(keys.getEncryptionKeyId())
                    .peers(peers(keys));
            if (hasText(h.getProvider())) {
                b.provider(h.getProvider());
            } else if (hasText(h.getConfig())) {
                b.pkcs11Config(h.getConfig());
            } else if (hasText(h.getLibrary())) {
                b.pkcs11Config("--name=mle\nlibrary=" + h.getLibrary() + "\n"
                        + (h.getSlot() != null ? "slot=" + h.getSlot() : "slotListIndex=" + h.getSlotListIndex()) + "\n");
            } else {
                throw new IllegalStateException("mle.keys.hsm.enabled=true needs mle.keys.hsm.config, library or provider");
            }
            return b.build();
        }

        /** Partner public keys for an HSM setup: peer-jwks, trust-store or Vault, in that order. */
        private static KeyProvider peers(MleProperties.Keys keys) {
            if (keys.getPeerJwks() != null) {
                return JwkSetKeyProvider.builder().ownKeys(new JWKSet()).peerKeys(parse(read(keys.getPeerJwks())))
                        .peerKeyPolicy(peerKeyPolicy(keys)).build();
            }
            if (keys.getTrustStore().getLocation() != null) {
                try {
                    JWKSet peer = JWKSet.load(load(keys.getTrustStore()), null).toPublicJWKSet();
                    return JwkSetKeyProvider.builder().ownKeys(new JWKSet()).peerKeys(peer)
                            .peerKeyPolicy(peerKeyPolicy(keys)).build();
                } catch (java.security.KeyStoreException e) {
                    throw new IllegalStateException("Cannot read the trust store: " + e.getMessage(), e);
                }
            }
            MleProperties.Vault v = keys.getVault();
            if (hasText(v.getAddress()) && (hasText(v.getPeerSecretPath()) || hasText(v.getSecretPath()))) {
                return VaultKeys.builder(v)
                        .secretPath(hasText(v.getPeerSecretPath()) ? v.getPeerSecretPath() : v.getSecretPath())
                        .peerSecretPath(null)
                        .peerKeyPolicy(peerKeyPolicy(keys))
                        .build();
            }
            throw new IllegalStateException("With mle.keys.hsm, set the partner keys: mle.keys.peer-jwks, "
                    + "mle.keys.trust-store.location or mle.keys.vault.address and peer-secret-path");
        }
    }

    static io.mle.core.key.PeerKeyPolicy peerKeyPolicy(MleProperties.Keys keys) {
        io.mle.core.key.PeerKeyPolicy.Builder b = io.mle.core.key.PeerKeyPolicy.builder().pins(keys.getPinnedThumbprints());
        java.util.List<java.security.cert.X509Certificate> anchors = new java.util.ArrayList<>();
        for (Resource r : keys.getPeerTrustAnchors()) {
            try (InputStream in = r.getInputStream()) {
                for (java.security.cert.Certificate c : java.security.cert.CertificateFactory.getInstance("X.509").generateCertificates(in)) {
                    anchors.add((java.security.cert.X509Certificate) c);
                }
            } catch (IOException | java.security.cert.CertificateException e) {
                throw new IllegalStateException("Cannot read trust anchors from " + r + ": " + e.getMessage(), e);
            }
        }
        return b.trustAnchors(anchors).build();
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

package io.mle.spring;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.mle.core.InMemoryReplayCache;
import io.mle.core.JdbcReplayCache;
import io.mle.core.MleException;
import io.mle.core.PayloadProtector;
import io.mle.core.ReplayCache;
import io.mle.core.SetIfAbsentReplayCache;
import io.mle.core.key.KeyProvider;
import io.mle.core.key.KeyProviders;
import io.mle.core.route.Destination;
import java.lang.reflect.Proxy;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import javax.sql.DataSource;
import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

class MleReplayStoreAutoConfigurationTest {

    static final KeyProviders.TestParties PARTIES = KeyProviders.generateTestParties();
    static final String HOUR_OLD = PayloadProtector.builder().keyProvider(PARTIES.alice())
            .clock(Clock.fixed(Instant.now().minus(Duration.ofHours(1)), ZoneOffset.UTC)).build()
            .protect("{}".getBytes(UTF_8));

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(MleAutoConfiguration.class))
            .withBean(KeyProvider.class, PARTIES::bob)
            .withPropertyValues(
                    "mle.bind-destination=false", // one message is read on several topics here
                    "mle.routes[0].match.kafka-topic=orders.*",
                    "mle.routes[0].max-message-age=7d",
                    "mle.routes[0].detect-duplicates=true",
                    "mle.routes[1].match.kafka-topic=orders-dlt",
                    "mle.routes[1].max-message-age=0",
                    "mle.routes[1].detect-duplicates=false"); // DLT reprocessing re-reads the same ids

    @Test
    void perRouteAgeAndDuplicatesWithInMemoryDefault() {
        runner.run(ctx -> {
            assertThat(ctx).hasNotFailed().doesNotHaveBean(ReplayCache.class);
            PayloadProtector p = ctx.getBean(PayloadProtector.class);
            assertThatThrownBy(() -> p.unprotectWithHeaders(Destination.httpPath("/x"), HOUR_OLD))
                    .isInstanceOf(MleException.class).extracting("reason").isEqualTo(MleException.Reason.EXPIRED);
            p.confirmProcessed(p.unprotectWithHeaders(Destination.kafkaTopic("orders.events"), HOUR_OLD).pendingMark()); // as the Kafka listener does
            assertThatThrownBy(() -> p.unprotectWithHeaders(Destination.kafkaTopic("orders.events"), HOUR_OLD))
                    .isInstanceOf(MleException.class).extracting("reason").isEqualTo(MleException.Reason.REPLAYED);
            p.unprotectWithHeaders(Destination.kafkaTopic("orders-dlt"), HOUR_OLD);
            p.unprotectWithHeaders(Destination.kafkaTopic("orders-dlt"), HOUR_OLD);
        });
    }

    @Test
    void jdbcStore() {
        JdbcDataSource ds = new JdbcDataSource();
        ds.setURL("jdbc:h2:mem:springreplay;DB_CLOSE_DELAY=-1");
        runner.withBean(DataSource.class, () -> ds)
                .withPropertyValues("mle.replay.store=jdbc", "mle.replay.jdbc.initialize-schema=true")
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx.getBean(ReplayCache.class)).isInstanceOf(JdbcReplayCache.class);
                    PayloadProtector p = ctx.getBean(PayloadProtector.class);
                    p.confirmProcessed(p.unprotectWithHeaders(Destination.kafkaTopic("orders.a"), HOUR_OLD).pendingMark()); // as the Kafka listener does
                    assertThatThrownBy(() -> p.unprotectWithHeaders(Destination.kafkaTopic("orders.a"), HOUR_OLD))
                            .isInstanceOf(MleException.class);
                });
    }

    @Test
    void jdbcStoreWithoutDataSourceFails() {
        runner.withPropertyValues("mle.replay.store=jdbc")
                .run(ctx -> assertThat(ctx).hasFailed().getFailure().rootCause().hasMessageContaining("DataSource"));
    }

    @Test
    void redisStore() {
        Map<String, Duration> keys = new ConcurrentHashMap<>();
        runner.withBean(StringRedisTemplate.class, () -> fakeRedis(keys))
                .withPropertyValues("mle.replay.store=redis", "mle.replay.redis.key-prefix=app:")
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx.getBean(ReplayCache.class)).isInstanceOf(SetIfAbsentReplayCache.class);
                    PayloadProtector p = ctx.getBean(PayloadProtector.class);
                    p.confirmProcessed(p.unprotectWithHeaders(Destination.kafkaTopic("orders.a"), HOUR_OLD).pendingMark()); // as the Kafka listener does
                    assertThatThrownBy(() -> p.unprotectWithHeaders(Destination.kafkaTopic("orders.a"), HOUR_OLD))
                            .isInstanceOf(MleException.class);
                    assertThat(keys).hasSize(1);
                    assertThat(keys.keySet().iterator().next()).startsWith("app:");
                    // 7-day window: the id is kept until iat + 7d + skew
                    assertThat(keys.values().iterator().next()).isGreaterThan(Duration.ofDays(6));
                });
    }

    @Test
    void appReplayCacheBeanWins() {
        InMemoryReplayCache mine = new InMemoryReplayCache();
        runner.withBean(ReplayCache.class, () -> mine).withPropertyValues("mle.replay.store=jdbc")
                .run(ctx -> assertThat(ctx.getBean(ReplayCache.class)).isSameAs(mine));
    }

    @SuppressWarnings("unchecked")
    private static StringRedisTemplate fakeRedis(Map<String, Duration> keys) {
        ValueOperations<String, String> ops = (ValueOperations<String, String>) Proxy.newProxyInstance(
                ValueOperations.class.getClassLoader(), new Class<?>[] {ValueOperations.class}, (proxy, m, args) -> {
                    if (m.getName().equals("setIfAbsent") && args.length == 3 && args[2] instanceof Duration d) {
                        return keys.putIfAbsent((String) args[0], d) == null;
                    }
                    throw new UnsupportedOperationException(m.getName());
                });
        return new StringRedisTemplate() {
            @Override public ValueOperations<String, String> opsForValue() { return ops; }
            @Override public void afterPropertiesSet() { }
            @Override public Boolean hasKey(String key) { return keys.containsKey(key); }
        };
    }
}

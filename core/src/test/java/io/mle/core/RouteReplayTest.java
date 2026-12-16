package io.mle.core;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.mle.core.MleException.Reason;
import io.mle.core.key.KeyProviders;
import io.mle.core.key.KeyProviders.TestParties;
import io.mle.core.route.Destination;
import io.mle.core.route.Route;
import io.mle.core.route.Routes;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/** Per-route message age windows and duplicate checks, and the shared replay caches. */
class RouteReplayTest {

    static final byte[] MESSAGE = "{}".getBytes(UTF_8);
    static final Instant SENT = Instant.parse("2026-12-13T10:00:00Z");
    static final Destination REST = Destination.httpPath("/payments");
    static final Destination ORDERS = Destination.kafkaTopic("orders.events");
    static final Destination AUDIT = Destination.kafkaTopic("audit.events");
    static final Destination DLT = Destination.kafkaTopic("orders.events.DLT");

    static TestParties parties;
    static String oneHourOld;

    @BeforeAll
    static void keys() {
        parties = KeyProviders.generateTestParties();
        oneHourOld = PayloadProtector.builder().keyProvider(parties.alice())
                .clock(Clock.fixed(SENT, ZoneOffset.UTC)).build().protect(MESSAGE);
    }

    static PayloadProtector receiver(ReplayCache cache, boolean globalDuplicates) {
        Routes routes = Routes.builder()
                .route(Route.kafkaTopic("orders.events.DLT").maxMessageAge(Duration.ZERO).detectDuplicates(false))
                .route(Route.kafkaTopic("orders.*").maxMessageAge(Duration.ofDays(7)).detectDuplicates(true))
                .route(Route.kafkaTopic("audit.*").maxMessageAge(Duration.ZERO))
                .build();
        // One message is replayed on several topics here; destination binding has its own tests.
        PayloadProtector.Builder b = PayloadProtector.builder().keyProvider(parties.bob()).routes(routes).bindDestination(false)
                .clock(Clock.fixed(SENT.plus(Duration.ofHours(1)), ZoneOffset.UTC));
        if (cache != null) b.replayCache(cache).detectDuplicates(globalDuplicates);
        return b.build();
    }

    @Test
    void lateMessagesPassOnLongWindowRoutesButNotOnRest() {
        PayloadProtector bob = receiver(new InMemoryReplayCache(), false);
        assertThatThrownBy(() -> bob.unprotectWithHeaders(REST, oneHourOld))
                .isInstanceOf(MleException.class).extracting("reason").isEqualTo(Reason.EXPIRED);
        assertThat(bob.unprotectWithHeaders(ORDERS, oneHourOld).payload()).isEqualTo(MESSAGE);
        assertThat(bob.unprotectWithHeaders(AUDIT, oneHourOld).payload()).isEqualTo(MESSAGE);
    }

    @Test
    void duplicatesPerRoute() {
        PayloadProtector bob = receiver(new InMemoryReplayCache(), false);
        bob.unprotectWithHeaders(ORDERS, oneHourOld);
        assertThatThrownBy(() -> bob.unprotectWithHeaders(ORDERS, oneHourOld))
                .isInstanceOf(MleException.class).extracting("reason").isEqualTo(Reason.REPLAYED);
        // the DLT route reprocesses on purpose: no age check, no duplicate check
        assertThat(bob.unprotectWithHeaders(DLT, oneHourOld).payload()).isEqualTo(MESSAGE);
        assertThat(bob.unprotectWithHeaders(DLT, oneHourOld).payload()).isEqualTo(MESSAGE);
        // audit has no duplicate setting and the global one is off
        bob.unprotectWithHeaders(AUDIT, oneHourOld);
    }

    @Test
    void routeAskingForDuplicatesNeedsACache() {
        assertThatThrownBy(() -> receiver(null, false)).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("no replayCache");
    }

    @Test
    void setIfAbsentCacheUsesTtlAndPrefix() {
        Map<String, Duration> store = new ConcurrentHashMap<>();
        Clock now = Clock.fixed(SENT, ZoneOffset.UTC);
        ReplayCache cache = new SetIfAbsentReplayCache((k, ttl) -> store.putIfAbsent(k, ttl) == null, "p:", now);
        assertThat(cache.markIfFirstSeen("a", SENT.plus(Duration.ofDays(7)))).isTrue();
        assertThat(cache.markIfFirstSeen("a", SENT.plus(Duration.ofDays(7)))).isFalse();
        assertThat(store).containsEntry("p:a", Duration.ofDays(7));
        cache.markIfFirstSeen("b", SENT.minusSeconds(5));
        assertThat(store.get("p:b")).isEqualTo(Duration.ofSeconds(1));
    }

    @Test
    void jdbcCacheIsSharedBetweenInstancesAndForgetsExpiredIds() {
        JdbcDataSource ds = new JdbcDataSource();
        ds.setURL("jdbc:h2:mem:replay;DB_CLOSE_DELAY=-1");
        MutableClock clock = new MutableClock(SENT);
        JdbcReplayCache podA = new JdbcReplayCache(ds, "mle_replay", clock, 2);
        JdbcReplayCache podB = new JdbcReplayCache(ds, "mle_replay", clock, 2);
        podA.createTableIfMissing();
        podB.createTableIfMissing(); // idempotent

        assertThat(podA.markIfFirstSeen("id-1", SENT.plusSeconds(60))).isTrue();
        assertThat(podB.markIfFirstSeen("id-1", SENT.plusSeconds(60))).isFalse();
        clock.now = SENT.plusSeconds(120);
        assertThat(podB.markIfFirstSeen("id-1", SENT.plusSeconds(400))).isTrue(); // expired row taken over
        assertThat(podA.markIfFirstSeen("id-1", SENT.plusSeconds(400))).isFalse();

        // end to end through two receivers sharing the table
        PayloadProtector r1 = receiver(podA, false);
        PayloadProtector r2 = receiver(podB, false);
        r1.unprotectWithHeaders(ORDERS, oneHourOld);
        assertThatThrownBy(() -> r2.unprotectWithHeaders(ORDERS, oneHourOld))
                .isInstanceOf(MleException.class).extracting("reason").isEqualTo(Reason.REPLAYED);
    }

    static final class MutableClock extends Clock {
        volatile Instant now;
        MutableClock(Instant now) { this.now = now; }
        @Override public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }
}

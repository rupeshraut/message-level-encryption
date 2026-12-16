package io.mle.core;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.mle.core.key.KeyProviders;
import io.mle.core.route.Destination;
import io.mle.core.route.Route;
import io.mle.core.route.Routes;
import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.Test;

/** Ids recorded only after processing: a redelivery after a crash is accepted, a replay after success is not. */
class DeferredMarkingTest {

    final KeyProviders.TestParties parties = KeyProviders.generateTestParties();
    final Destination orders = Destination.kafkaTopic("orders.events");
    final Destination rest = Destination.httpPath("/api");
    final PayloadProtector bob = PayloadProtector.builder().keyProvider(parties.bob())
            .replayCache(new InMemoryReplayCache()).bindDestination(false) // same message on several destinations
            .routes(Routes.builder().route(Route.kafkaTopic("orders.*").maxMessageAge(Duration.ofDays(7))
                    .duplicateMarking(DuplicateMarking.AFTER_PROCESSING)).build())
            .build();
    final String jose = PayloadProtector.builder().keyProvider(parties.alice()).build().protect("{}".getBytes(UTF_8));

    @Test
    void redeliveryBeforeConfirmIsAcceptedReplayAfterIsNot() {
        UnprotectedPayload first = bob.unprotectWithHeaders(orders, jose);
        assertThat(first.pendingMark()).isNotNull();
        UnprotectedPayload redelivered = bob.unprotectWithHeaders(orders, jose); // consumer crashed: no confirm
        bob.confirmProcessed(redelivered.pendingMark());
        assertThatThrownBy(() -> bob.unprotectWithHeaders(orders, jose))
                .isInstanceOf(MleException.class).extracting("reason").isEqualTo(MleException.Reason.REPLAYED);
    }

    @Test
    void onReceiveRoutesStillRecordImmediately() {
        String other = PayloadProtector.builder().keyProvider(parties.alice()).build().protect("{}".getBytes(UTF_8));
        assertThat(bob.unprotectWithHeaders(rest, other).pendingMark()).isNull();
        assertThatThrownBy(() -> bob.unprotectWithHeaders(rest, other)).isInstanceOf(MleException.class);
    }

    @Test
    void cacheWithoutLookupIsRejectedAtBuild() {
        ReplayCache setOnly = (id, exp) -> true;
        assertThatThrownBy(() -> PayloadProtector.builder().keyProvider(parties.bob()).replayCache(setOnly)
                .duplicateMarking(DuplicateMarking.AFTER_PROCESSING).build())
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("isSeen");
    }

    @Test
    void markEncodesAndDecodes() {
        PendingReplayMark m = new PendingReplayMark("a:b-c", Instant.ofEpochMilli(1234));
        assertThat(PendingReplayMark.decode(m.encode())).isEqualTo(m);
        assertThat(PendingReplayMark.decode("garbage")).isNull();
        assertThat(PendingReplayMark.decode("x:y")).isNull();
    }
}

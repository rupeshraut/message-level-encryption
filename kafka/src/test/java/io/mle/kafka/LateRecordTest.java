package io.mle.kafka;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.mle.core.InMemoryReplayCache;
import io.mle.core.PayloadProtector;
import io.mle.core.key.KeyProviders;
import io.mle.core.route.Route;
import io.mle.core.route.Routes;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import org.apache.kafka.common.errors.SerializationException;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.apache.kafka.common.serialization.StringSerializer;
import org.junit.jupiter.api.Test;

/** A consumer that lagged an hour: accepted on topics with a long window, duplicates caught per topic. */
class LateRecordTest {

    final KeyProviders.TestParties parties = KeyProviders.generateTestParties();
    final PayloadProtector producerSide = PayloadProtector.builder().keyProvider(parties.alice())
            .clock(Clock.fixed(Instant.now().minus(Duration.ofHours(1)), ZoneOffset.UTC)).build();
    final PayloadProtector consumerSide = PayloadProtector.builder().keyProvider(parties.bob())
            .bindDestination(false) // one record is read from several topics here
            .replayCache(new InMemoryReplayCache()).detectDuplicates(false)
            .routes(Routes.builder()
                    .route(Route.kafkaTopic("orders.*.DLT").maxMessageAge(Duration.ZERO).detectDuplicates(false))
                    .route(Route.kafkaTopic("orders.*").maxMessageAge(Duration.ofDays(7)).detectDuplicates(true))
                    .build())
            .build();

    @Test
    void lateRecords() {
        byte[] wire = new MleSerializer<>(new StringSerializer(), producerSide).serialize("orders.events", "o-1");
        MleDeserializer<String> in = new MleDeserializer<>(new StringDeserializer(), consumerSide);

        assertThatThrownBy(() -> in.deserialize("payments.events", wire)).isInstanceOf(SerializationException.class)
                .hasRootCauseMessage(rootMessage(() -> in.deserialize("payments.events", wire)));
        assertThat(in.deserialize("orders.events", wire)).isEqualTo("o-1");
        assertThatThrownBy(() -> in.deserialize("orders.events", wire)).isInstanceOf(SerializationException.class);
        assertThat(in.deserialize("orders.events.DLT", wire)).isEqualTo("o-1");
        assertThat(in.deserialize("orders.events.DLT", wire)).isEqualTo("o-1");
    }

    private static String rootMessage(Runnable r) {
        try {
            r.run();
            return "";
        } catch (RuntimeException e) {
            Throwable t = e;
            while (t.getCause() != null) t = t.getCause();
            assertThat(t.getMessage()).contains("older than");
            return t.getMessage();
        }
    }
}

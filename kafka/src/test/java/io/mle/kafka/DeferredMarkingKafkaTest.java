package io.mle.kafka;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.mle.core.DuplicateMarking;
import io.mle.core.InMemoryReplayCache;
import io.mle.core.PayloadProtector;
import io.mle.core.key.KeyProviders;
import io.mle.core.route.Route;
import io.mle.core.route.Routes;
import io.mle.kafka.spring.MleKafkaFactoryPostProcessor;
import io.mle.kafka.spring.MleReplayInterceptor;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.common.errors.SerializationException;
import org.apache.kafka.common.header.internals.RecordHeaders;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.apache.kafka.common.serialization.StringSerializer;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.StaticListableBeanFactory;
import org.springframework.kafka.config.ConcurrentKafkaListenerContainerFactory;
import org.springframework.kafka.listener.CompositeRecordInterceptor;
import org.springframework.kafka.listener.RecordInterceptor;

class DeferredMarkingKafkaTest {

    final KeyProviders.TestParties parties = KeyProviders.generateTestParties();
    final PayloadProtector consumerSide = PayloadProtector.builder().keyProvider(parties.bob())
            .replayCache(new InMemoryReplayCache())
            .routes(Routes.builder().route(Route.kafkaTopic("orders.*").maxMessageAge(Duration.ofDays(7))
                    .detectDuplicates(true).duplicateMarking(DuplicateMarking.AFTER_PROCESSING)).build())
            .build();
    final MleDeserializer<String> in = new MleDeserializer<>(new StringDeserializer(), consumerSide);
    final byte[] wire = new MleSerializer<>(new StringSerializer(), PayloadProtector.builder()
            .keyProvider(parties.alice()).build()).serialize("orders.events", "o-1");

    @Test
    void crashBeforeSuccessIsRedeliveredSuccessThenBlocksReplays() {
        RecordHeaders h1 = new RecordHeaders();
        assertThat(in.deserialize("orders.events", h1, wire)).isEqualTo("o-1");
        assertThat(MleKafkaReplay.pendingMark(h1)).isNotNull();

        RecordHeaders h2 = new RecordHeaders(); // redelivery after a crash
        assertThat(in.deserialize("orders.events", h2, wire)).isEqualTo("o-1");
        new MleReplayInterceptor<String, String>(new MleKafkaReplay(consumerSide))
                .success(new ConsumerRecord<>("orders.events", 0, 1L, null, "o-1") {
                    @Override public org.apache.kafka.common.header.Headers headers() { return h2; }
                }, null);

        assertThatThrownBy(() -> in.deserialize("orders.events", new RecordHeaders(), wire))
                .isInstanceOf(SerializationException.class);
    }

    @Test
    void pendingHeaderFromTheBrokerIsNotTrusted() {
        RecordHeaders spoofed = new RecordHeaders();
        spoofed.add(MleKafkaConfig.PENDING_REPLAY_HEADER, "99999999999999:forged".getBytes(StandardCharsets.US_ASCII));
        in.deserialize("orders.events", spoofed, wire);
        assertThat(MleKafkaReplay.pendingMark(spoofed).messageId()).isNotEqualTo("forged");
        assertThat(spoofed.headers(MleKafkaConfig.PENDING_REPLAY_HEADER)).hasSize(1);
    }

    @Test
    @SuppressWarnings({"unchecked", "rawtypes"})
    void postProcessorAddsInterceptorNextToTheAppsOwn() {
        ConcurrentKafkaListenerContainerFactory<String, String> factory = new ConcurrentKafkaListenerContainerFactory<>();
        RecordInterceptor<String, String> mine = (r, c) -> r;
        factory.setRecordInterceptor(mine);
        StaticListableBeanFactory beans = new StaticListableBeanFactory(Map.of("p", consumerSide));
        new MleKafkaFactoryPostProcessor(beans.getBeanProvider(PayloadProtector.class))
                .postProcessAfterInitialization(factory, "kafkaListenerContainerFactory");
        assertThat(factory.getRecordInterceptor()).isInstanceOf(CompositeRecordInterceptor.class);
        assertThat(factory.getBatchInterceptor()).isInstanceOf(MleReplayInterceptor.class);
    }
}

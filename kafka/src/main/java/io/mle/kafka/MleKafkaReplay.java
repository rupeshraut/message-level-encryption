package io.mle.kafka;

import io.mle.core.PayloadProtector;
import io.mle.core.PendingReplayMark;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.ConsumerRecords;
import org.apache.kafka.common.header.Header;
import org.apache.kafka.common.header.Headers;

/**
 * Records message ids after processing, for topics whose route uses
 * {@code DuplicateMarking.AFTER_PROCESSING}. With Spring Kafka this happens automatically (a record and
 * batch interceptor, see {@code MleKafkaAutoConfiguration}). With the plain consumer, call
 * {@link #confirmProcessed(ConsumerRecord)} after handling each record, before committing:
 *
 * <pre>{@code
 * for (ConsumerRecord<String, String> r : consumer.poll(timeout)) {
 *     handle(r);
 *     replay.confirmProcessed(r);
 * }
 * consumer.commitSync();
 * }</pre>
 *
 * A crash between handling and commit makes Kafka redeliver the record; since its id was recorded only
 * after handling, a crash during handling leaves it unrecorded and the redelivery is accepted.
 */
public final class MleKafkaReplay {

    private final PayloadProtector protector;

    public MleKafkaReplay(PayloadProtector protector) {
        this.protector = Objects.requireNonNull(protector, "protector");
    }

    /** Records the record's pending message id, if it has one. */
    public void confirmProcessed(ConsumerRecord<?, ?> record) {
        confirmProcessed(record.headers());
    }

    public void confirmProcessed(ConsumerRecords<?, ?> records) {
        for (ConsumerRecord<?, ?> r : records) {
            confirmProcessed(r);
        }
    }

    public void confirmProcessed(Headers headers) {
        PendingReplayMark mark = pendingMark(headers);
        if (mark != null) {
            protector.confirmProcessed(mark);
        }
    }

    /** The pending mark that {@link MleDeserializer} left on the record, or {@code null}. */
    public static PendingReplayMark pendingMark(Headers headers) {
        if (headers == null) {
            return null;
        }
        Header h = headers.lastHeader(MleKafkaConfig.PENDING_REPLAY_HEADER);
        return h == null || h.value() == null ? null
                : PendingReplayMark.decode(new String(h.value(), StandardCharsets.US_ASCII));
    }
}

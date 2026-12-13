package io.mle.kafka.spring;

import io.mle.kafka.MleKafkaReplay;
import org.apache.kafka.clients.consumer.Consumer;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.ConsumerRecords;
import org.springframework.kafka.listener.BatchInterceptor;
import org.springframework.kafka.listener.RecordInterceptor;

/**
 * Records pending message ids when a listener succeeds (topics with
 * {@code DuplicateMarking.AFTER_PROCESSING}). Nothing is recorded when the listener fails, so the
 * retry or redelivery of that record is accepted.
 */
public class MleReplayInterceptor<K, V> implements RecordInterceptor<K, V>, BatchInterceptor<K, V> {

    private final MleKafkaReplay replay;

    public MleReplayInterceptor(MleKafkaReplay replay) {
        this.replay = replay;
    }

    @Override
    public ConsumerRecord<K, V> intercept(ConsumerRecord<K, V> record, Consumer<K, V> consumer) {
        return record;
    }

    @Override
    public void success(ConsumerRecord<K, V> record, Consumer<K, V> consumer) {
        replay.confirmProcessed(record);
    }

    @Override
    public ConsumerRecords<K, V> intercept(ConsumerRecords<K, V> records, Consumer<K, V> consumer) {
        return records;
    }

    @Override
    public void success(ConsumerRecords<K, V> records, Consumer<K, V> consumer) {
        replay.confirmProcessed(records);
    }
}

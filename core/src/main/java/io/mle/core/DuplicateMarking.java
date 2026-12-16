package io.mle.core;

/** When a message id ({@code jti}) is recorded by the duplicate check. */
public enum DuplicateMarking {

    /**
     * Checked and recorded in one atomic step while the message is unprotected. Right for REST, where
     * a retry is a new message with a new id.
     */
    ON_RECEIVE,

    /**
     * Checked while the message is unprotected, recorded only when processing succeeded
     * ({@link PayloadProtector#confirmProcessed}). Right for Kafka and MQ: a message redelivered after
     * a consumer crash is accepted again instead of being rejected as a replay. The check and the
     * record are two steps, so two consumers handling the same id at the same moment can both pass;
     * on Kafka one partition has one consumer, which makes that rare. Needs a ReplayCache that supports
     * {@link ReplayCache#isSeen}.
     */
    AFTER_PROCESSING,

    /**
     * AFTER_PROCESSING for Kafka topics and JMS queues and topics (their integrations record the id once
     * the listener succeeded), ON_RECEIVE for everything else, including direct {@code unprotect} calls.
     * Falls back to ON_RECEIVE when the ReplayCache cannot look ids up. The Spring default. With a plain
     * Kafka consumer, call {@code MleKafkaReplay.confirmProcessed} after handling each record.
     */
    AUTO
}

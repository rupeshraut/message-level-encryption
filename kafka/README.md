# mle-kafka

Message level encryption for Kafka record values: JWS signed, then JWE encrypted, by the core `PayloadProtector`.

## How it works

`MleSerializer` wraps your normal serializer: it serializes the value, protects the bytes, and adds the
header `mle-protected: jose`. `MleDeserializer` does the reverse before your normal deserializer runs.

It is a serializer, not a `ProducerInterceptor`, on purpose. Kafka catches and only logs interceptor
exceptions and then sends the original record, so a failed encryption would leak plaintext. A
serializer failure aborts the send instead.

Keys are not encrypted, because random-IV encryption would break partitioning and compaction.
Tombstones (`null` values) stay `null`.

## Without Spring

```java
props.put(VALUE_SERIALIZER_CLASS_CONFIG, MleSerializer.class);
props.put(MleKafkaConfig.VALUE_SERIALIZER_DELEGATE, StringSerializer.class);   // your serializer
props.put(MleKafkaConfig.PROTECTOR, protector);                                  // core PayloadProtector

props.put(VALUE_DESERIALIZER_CLASS_CONFIG, MleDeserializer.class);
props.put(MleKafkaConfig.VALUE_DESERIALIZER_DELEGATE, StringDeserializer.class);
props.put(MleKafkaConfig.PROTECTOR, protector);
```

Or pass instances: `new KafkaProducer<>(props, new StringSerializer(), new MleSerializer<>(new StringSerializer(), protector))`.
If you can only pass strings (properties files), set `mle.protector.supplier.class` to a `Supplier<PayloadProtector>` class.

## With Spring Boot 4

Add `:kafka` and `:spring`. Every Spring Kafka `DefaultKafkaProducerFactory` / `DefaultKafkaConsumerFactory`
gets its value (de)serializer wrapped automatically; your configured (de)serializer becomes the delegate.
If the consumer uses `ErrorHandlingDeserializer`, the decryptor goes inside it, so bad records reach
your error handler / DLT instead of blocking the partition.

| Property | Default | Meaning |
|---|---|---|
| `mle.enabled` | `true` | Global switch (shared spring module) |
| `mle.kafka.enabled` | `true` | Register the Kafka wrapping at all |

## Several partners

Each record is protected for its topic. With `mle.routes` (or a `Routes` bean), `payments.request` is
encrypted to the payments partner, `ledger.*` to the ledger partner, and `payments.response` only accepts
records signed by `payments-sig-*` (others fail with `SerializationException`, cause reason
`SENDER_NOT_ALLOWED`, so `ErrorHandlingDeserializer` sends them to the DLT). See
[docs/multi-partner.md](../docs/multi-partner.md).

## On / off

* Global: the core switch (`MleSwitch`, or `mle.enabled`). Off means records are sent in clear.
* Per client: Kafka property `mle.enabled=false`, or `setEnabled(false)` on the serializer.
* Records that arrive protected are always decrypted, even when switched off, so turning it off never
  leaves consumers with unreadable data.
* Records that arrive in clear are rejected when the inbound policy is `REQUIRED` and accepted when it
  is `OPTIONAL` (use that during rollout).

## Message age (replay protection)

Core signs `iat` and `jti` into every message and, by default, rejects messages older than 5 minutes
(plus 60 s clock skew) with `MleException` reason `EXPIRED`. That fits REST, but Kafka and MQ messages
are read late on purpose: consumer lag, offset resets, a new consumer group, DLT reprocessing. Give
those destinations their own window per route, as long as the topic retention, or 0 to turn the age
check off, and catch duplicates with the `jti` check on a shared store instead:

```yaml
mle:
  replay:
    max-age: 5m                 # REST and anything without a route
    store: redis                # or jdbc; shared across pods
  routes:
    - match: { kafka-topic: "orders.*.DLT" }   # before the wider pattern: first match wins
      max-message-age: 0
      detect-duplicates: false
    - match: { kafka-topic: "orders.*" }
      max-message-age: 7d
      detect-duplicates: true
      duplicate-marking: after-processing
```

Set `duplicate-marking: after-processing` on those routes so a message redelivered after a consumer
crash is accepted again: the deserializer only checks the `jti` and leaves it in the record header
`mle-replay-pending`, and the id is recorded when the listener succeeds. With Spring Kafka this is
automatic (a record and batch interceptor is added to listener container factories, next to your own).
With the plain consumer, call `new MleKafkaReplay(protector).confirmProcessed(record)` after handling
each record, before committing. A crash after success but before the offset commit still redelivers a
recorded id, which is then rejected as `REPLAYED` and goes to the DLT.
See [docs/multi-partner.md](../docs/multi-partner.md#message-age-and-duplicates-per-route).

## Virtual threads

Nothing to configure: on Java 21+ with `spring.threads.virtual.enabled=true`, listener containers run on
virtual threads and the MLE serializers run there too. See [virtual threads](../docs/virtual-threads.md).

# mle-mq

Message level encryption for JMS: IBM MQ, Solace, and any Jakarta JMS 3.x provider (tested on
IBM MQ, Artemis; Solace wiring is unit tested and has a container test).

## How it works

JMS has no interceptor API, so the module wraps the provider's `ConnectionFactory`. Everything created
from it (connections, sessions, `JMSContext`, producers, consumers, listeners) is wrapped too:

* send: the body of `TextMessage` / `BytesMessage` (or a `String` / `byte[]` body on `JMSProducer`)
  is replaced by the JOSE string, and the property `mleProtected=jose` is set. Text stays text and
  bytes stay bytes, so non-Java MQ / Solace consumers still see the same message type.
* receive: `receive*()`, `receiveBody*()` and message listeners get the decrypted body.
* Map / Object / Stream messages are refused while protection is on, rather than sent in clear.

## Without Spring

```java
// IBM MQ
MQConnectionFactory mq = new MQConnectionFactory();
mq.setHostName("mq-host"); mq.setPort(1414); mq.setQueueManager("QM1");
mq.setChannel("DEV.APP.SVRCONN"); mq.setTransportType(WMQConstants.WMQ_CM_CLIENT);
ConnectionFactory cf = MleConnectionFactories.wrap(mq, protector);

// Solace
SolConnectionFactory sol = SolJmsUtility.createConnectionFactory();
sol.setHost("tcp://solace-host:55555"); sol.setVPN("default"); sol.setUsername("app");
ConnectionFactory cf = MleConnectionFactories.wrap(sol, protector);
```

Finish the vendor setup before wrapping: the wrapper keeps every JMS interface of the vendor factory
(`QueueConnectionFactory`, `TopicConnectionFactory`, ...) but is not an instance of the vendor class.

## With Spring Boot 4

Add `:mq` and `:spring`. JMS `ConnectionFactory` beans (from the IBM MQ or Solace starter, or your own)
are wrapped, so `JmsTemplate` and `@JmsListener` work unchanged. A Spring caching factory whose target
is already wrapped is left alone, so nothing is encrypted twice.

| Property | Default | Meaning |
|---|---|---|
| `mle.enabled` | `true` | Global switch (shared spring module) |
| `mle.mq.enabled` | `true` | Register the JMS wrapping at all |
| `mle.mq.connection-factory-beans` | all | Comma list of bean names to wrap |

## Several partners

Each message is protected for its queue or topic: the producer's destination (or the one passed to
`send`) picks the partner key, and inbound messages are checked against the allow-list of
`getJMSDestination()`. Configure with `mle.routes` entries using `jms-queue` or `jms-topic`. See
[docs/multi-partner.md](../docs/multi-partner.md).

## On / off and failures

Same rules as Kafka: off sends in clear, protected messages are always decrypted, clear messages are
rejected under `REQUIRED` and accepted under `OPTIONAL`. A decrypt failure throws `JMSException`
(classic API) or `JMSRuntimeException` (simplified API, listeners). Use a transacted session or
`CLIENT_ACKNOWLEDGE` so the message is rolled back to the queue and ends up on the backout / dead
message queue (IBM MQ `BOTHRESH`/`BOQNAME`, Solace max-redelivery + DMQ) instead of being lost.

## Tests

`ArtemisJmsTest` runs anywhere. `IbmMqIT` and `SolaceIT` start real brokers with Testcontainers.
Solace needs a Docker host that allows a 1M open-files limit; skip it with `-Dmle.skip.solace=true`.

## Message age (replay protection)

Core signs `iat` and `jti` into every message and, by default, rejects messages older than 5 minutes
(plus 60 s clock skew) with `MleException` reason `EXPIRED`. Messaging is asynchronous: consumer lag,
a stopped consumer or messages parked on a queue can easily exceed that. For Kafka and MQ consumers,
raise the limit to the longest backlog you accept (`mle.replay.max-age`, or
`PayloadProtector.Builder.maxMessageAge(Duration)`; `null`/0 turns the check off). Keep duplicate
detection (`ReplayCache`) off for these transports, because broker redelivery would trip it.

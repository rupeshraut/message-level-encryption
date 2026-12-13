# Several partners: per-destination keys

One application often talks to several partner applications over the same infrastructure: one Kafka
cluster with request and response topics per partner, several MQ queues, several partner APIs. Each
partner has its own key pair, so the JWE and the sender checks must be specific to the destination.

## Model

- **Your own keys stay one set.** You sign everything with your one signing key and decrypt with your
  own encryption keys (`own-jwks`), whatever the destination. Decryption needs no routing: the JWE
  header's `kid` names your key.
- **One partner registry.** Every partner's public keys go in the one `peer-jwks` (in Vault, or a JWKS
  file), each with its own kid: `payments-sig-2026q4`, `payments-enc-2026q4`, `ledger-sig-…`, `ledger-enc-…`.
- **Routes** map a destination to a partner:
  - `encrypt-to`: the partner encryption kid that outbound payloads on this destination are encrypted to;
  - `accept-from`: signing kid patterns accepted inbound on this destination. Without it, any partner in
    the registry could post to any topic. Others are rejected with reason `SENDER_NOT_ALLOWED`;
  - `enabled`: per-destination switch on top of `mle.enabled` (off sends in clear and accepts clear);
  - `inbound-policy`: per-destination `required` / `optional`;
  - `max-message-age`, `detect-duplicates`, `duplicate-marking`: per-destination replay protection (below).

Destinations without a route use the defaults (`keys.encryption-key-id`, any registered sender), so a
single-partner setup keeps working with no change. With several partners in the registry and no default
kid, an unrouted destination fails with `KEY_NOT_FOUND` instead of guessing a partner.

## Configuration (Spring Boot 4)

```yaml
mle:
  keys:
    vault:
      address: https://vault.example.com:8200
      secret-path: mle/hub-service      # own-jwks + peer-jwks (all partners)
  routes:                               # first match wins; put specific patterns first
    - match: { kafka-topic: "payments.request" }
      encrypt-to: payments-enc-2026q4
    - match: { kafka-topic: "payments.response" }
      accept-from: [ "payments-sig-*" ]
    - match: { kafka-topic: "ledger.*" }          # request and response topics of one partner
      encrypt-to: ledger-enc-2026q4
      accept-from: [ "ledger-sig-*" ]
    - match: { jms-queue: "SETTLE.REQ" }          # IBM MQ or Solace
      encrypt-to: settle-enc-2026q4
    - match: { jms-queue: "SETTLE.RES" }
      accept-from: [ "settle-sig-*" ]
    - match: { url: "https://cards.partner.com/**" }   # REST client calls
      encrypt-to: cards-enc-2026q4
      accept-from: [ "cards-sig-*" ]
    - match: { path: "/cards/**" }                # REST server endpoints
      accept-from: [ "cards-sig-*" ]
    - match: { kafka-topic: "audit.**" }
      enabled: false
    - match: { kafka-topic: "orders.*" }          # read late on purpose: long window + shared jti check
      max-message-age: 7d
      detect-duplicates: true
      duplicate-marking: after-processing
  reply:
    derive-from-signer-kid: true                  # default
    keys:                                         # optional explicit mappings, checked first
      - signer: "legacy-partner-signing"
        encrypt-to: legacy-partner-enc
```

Match keys: `kafka-topic`, `jms-queue`, `jms-topic`, `url` (full URL the client calls; query string
dropped, scheme and host lower-cased, default port dropped) and `path` (request path on the server,
without the context path). Set exactly one per route. Patterns: `**` matches anything, `*` matches
anything except `/` (so for topics and queues, which have no `/`, they behave the same).

An application can define its own `io.mle.core.route.Routes` bean instead.

## Without Spring

```java
Routes routes = Routes.builder()
        .route(Route.kafkaTopic("payments.request").encryptTo("payments-enc-2026q4"))
        .route(Route.kafkaTopic("payments.response").acceptFrom("payments-sig-*"))
        .route(Route.jmsQueue("SETTLE.REQ").encryptTo("settle-enc-2026q4"))
        .route(Route.url("https://cards.partner.com/**").encryptTo("cards-enc-2026q4").acceptFrom("cards-sig-*"))
        .build();

PayloadProtector protector = PayloadProtector.builder()
        .keyProvider(vaultKeyProvider)   // own keys + registry of all partners
        .routes(routes)
        .build();
```

The transports pass the destination of every message, so nothing else changes:

| Transport | Route key |
|---|---|
| `MleSerializer` / `MleDeserializer` | record topic |
| JMS wrapper (`MleConnectionFactories.wrap`) | outbound: the producer's or the `send(destination, …)` destination; inbound: `Message.getJMSDestination()` (queue or topic name; a `queue:///` prefix is dropped) |
| `MleClientHttpRequestInterceptor` | request URL |
| `MleHttpClientSupport` | the URI passed to `body(uri, builder, bytes)` and `bodyHandler(uri)` |
| `MleServletFilter` | request path; a sender not on the allow-list gets 403 |

Direct calls: `protector.protect(Destination.kafkaTopic("payments.request"), bytes)`,
`protector.unprotectWithHeaders(destination, jose)`, `protector.protectFor("payments-enc-2026q4", bytes, headers)`.

## Replies (REST responses)

A server encrypts its response to whoever signed the request, found from the request's JWS `kid`:

1. an explicit `mle.reply.keys` mapping whose `signer` pattern matches;
2. otherwise the signer kid with `-sig-` replaced by `-enc-` (`payments-sig-2026q4` → `payments-enc-2026q4`,
   the mle-keytool naming), if that key is in the registry;
3. otherwise the `path` route's `encrypt-to`, then the default key.

So partners that rotate their signing and encryption keys together under one suffix need no reply
configuration. A partner whose kids do not follow `<app>-sig|enc-<suffix>` needs a `reply.keys` entry.
A bodiless request (GET) with `X-MLE-Accept: jose` has no signer, so step 3 applies.

Kafka and JMS replies go to a response topic or queue, which has its own route.

## Message age and duplicates per route

Every message carries a signed `iat` and `jti`. The global window (`mle.replay.max-age`, 5 minutes)
suits REST, where calls arrive within seconds. Kafka and MQ messages are stored and can be read much
later on purpose, so a 5-minute window rejects lagging consumers, offset resets and DLT reprocessing.
Per route:

| Route setting | Effect |
| --- | --- |
| `max-message-age: 7d` | accept messages up to 7 days old (match the topic retention) |
| `max-message-age: 0` | no age check on this route |
| `detect-duplicates: true` | reject a `jti` seen before, using `mle.replay.store` |
| `detect-duplicates: false` | no duplicate check here, even if `mle.replay.detect-duplicates` is on |
| `duplicate-marking: after-processing` | check the `jti` on receive, record it only when processing succeeded (Kafka listener success, JMS commit) |

Ids are kept until the message's window ends, or for `mle.replay.duplicate-retention` (default 7 days)
on routes without an age check. Stores (`mle.replay.store`):

- `in-memory` (default): one instance only.
- `jdbc`: `JdbcReplayCache` on the app's `DataSource`, table `mle_replay(jti VARCHAR(128) PRIMARY KEY,
  expires_at BIGINT)`; `mle.replay.jdbc.initialize-schema=true` creates it (use your migration tool in
  production). Expired rows are purged as it goes.
- `redis`: `SetIfAbsentReplayCache` on the app's `StringRedisTemplate` (`SET NX` with expiry; needs
  `spring-data-redis`). Without Spring, pass any client's set-if-absent call to `SetIfAbsentReplayCache`.
- A `ReplayCache` bean of the app wins over all three.

A store that is down fails the message (it is not accepted unchecked).

**When ids are recorded.** `on-receive` (default) records the `jti` in one atomic step while
decrypting: right for REST, where a retry is a new message. On a broker that would reject a message
redelivered after a consumer crash, so Kafka and MQ routes should use `after-processing`: the `jti` is
only checked while decrypting and recorded once processing succeeded.

- Kafka: `MleDeserializer` leaves the id in the record header `mle-replay-pending` (a header with that
  name from the broker is removed first). Spring Kafka records it through `MleReplayInterceptor`, added
  automatically to listener container factories; plain consumers call `MleKafkaReplay.confirmProcessed(record)`.
- JMS: recorded on `commit()` of a transacted session, `acknowledge()` of a CLIENT_ACKNOWLEDGE
  `JMSContext`, or when `onMessage` returns; dropped on rollback.
- Needs a store that can look an id up without recording it: in-memory, JDBC, and Redis through
  `StringRedisTemplate` all can.
- Check and record are two steps, so two consumers handling the same id at the same moment could both
  pass. On Kafka a partition has one consumer, which makes this rare; the second record logs a warning.
- A crash after success but before the offset commit or acknowledge still redelivers an id that was
  recorded: it is rejected as `REPLAYED` and, with `ErrorHandlingDeserializer`, lands on the DLT.

## Efficiency

- Keys are parsed once per Vault refresh (default 5 minutes) and indexed by kid; lookups are a map get.
  Vault reads are lock-free while fresh, and a refresh never blocks other threads once keys are loaded.
- Nimbus signers, verifiers, encrypters and decrypters are cached per kid (they are thread-safe) and
  rebuilt only when the key behind a kid changes.
- Route resolution is cached per destination (bounded at 10,000 entries, so URLs with ids in the path
  cannot grow it without limit).

Per message, the cost stays the RSA work (about 3 ms with RSA-3072, see the benchmarks); routing adds
close to nothing.

## Things to know

- The allow-list check runs after decryption and signature verification, because the signer kid is
  inside the encrypted JWS. A rejected message has still been decrypted and, with duplicate detection
  on, its `jti` recorded.
- With `accept-from` set, encrypt-only messages (no signature) are rejected: their sender is unknown.
- Protected messages are decrypted even on a switched-off route, as with the global switch, and the
  allow-list still applies to them.

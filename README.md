# Message Level Encryption

Java 17 library for payload-level JWS/JWE protection on Nimbus JOSE+JWT, with interceptors for
REST, Kafka and JMS (IBM MQ, Solace). Protection can be turned on and off at runtime, and every
module works with or without Spring. One application can talk to several partners, each Kafka topic,
JMS queue or URL with its own partner key and sender allow-list ([docs/multi-partner.md](docs/multi-partner.md)).

| Module | What it is |
|---|---|
| `core` | `PayloadProtector` (sign-then-encrypt by default), key providers (JWKS, KeyStore, HashiCorp Vault), replay protection. No Spring. |
| `spring` | Spring Boot 4 auto-configuration from `mle.*` properties. |
| `rest` | Servlet filter, JDK HttpClient helpers, Spring client interceptor; body `{"encData": "..."}`. |
| `kafka` | Kafka producer/consumer interceptors or serializers. |
| `mq` | JMS (IBM MQ, Solace) helpers. |
| `keytool` | `mle-keytool` CLI: CSR-based key setup per environment, JWKS for Vault, partner cert import. |

Build: `./gradlew build` (JDK 17 or newer). The jars target Java 17 and run on 17, 21 and 25, with or
without virtual threads ([docs/virtual-threads.md](docs/virtual-threads.md)). Run the tests on another
installed JDK with `./gradlew test -PtestJava=17`.

Benchmarks (JMH, opt-in, not part of the normal build): `./gradlew -Pbenchmarks :benchmarks:jmh`. See [benchmarks](benchmarks/README.md).

## Documentation

- [core](core/README.md): `PayloadProtector`, key providers, Vault, replay protection
- [kafka](kafka/README.md): Kafka serializers and Spring wiring
- [mq](mq/README.md): JMS (IBM MQ, Solace) wrapping and Spring wiring
- [Several partners](docs/multi-partner.md): per-topic, per-queue and per-URL partner keys, sender allow-lists, replies
- [keytool](keytool/README.md): `mle-keytool` CLI
- [Java 17 and virtual threads](docs/virtual-threads.md): supported runtimes, turning virtual threads on, pinning
- [Key and certificate generation](docs/key-generation.md): mle-keytool, OpenSSL and Venafi `vcert` routes
- [JOSE threat model review](.claude/skills/jose-threat-model-review/SKILL.md): Claude Code skill for a zero-trust security review of the JOSE code (run `/jose-threat-model-review` in this repo)

Never commit private keys. The `.gitignore` excludes `keys/`, `*.p12`, `*.jks`, `*-key.pem` and `*.jwks.json`;
production keys live in Vault.

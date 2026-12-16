# Java 17 and virtual threads

The library is compiled for **Java 17** (`--release 17`) and runs unchanged on any later JDK. Applications
on Java 21 or later can run it on **virtual threads**; applications on Java 17 use platform threads as
before. There is one jar for both: no multi-release jar and no Java 21 APIs in the library.

CI runs the full test suite on JDK 17, 21 and 25 (`.github/workflows/build.yml`).

## What the library does for virtual threads

A virtual thread that blocks while it holds a monitor (`synchronized`) cannot unmount and **pins** its
carrier thread on Java 21-23 (Java 24+ fixed this, JEP 491). The library avoids that, so the same code
scales on 21 and is still correct on 17:

| Place | How it behaves |
|---|---|
| Vault AppRole login (`VaultKeyProvider`) | The blocking login HTTP call runs under a `ReentrantLock`, not `synchronized`. Callers with a valid token never lock. |
| Vault key refresh | Lock-free while keys are fresh; one thread refreshes under a `ReentrantLock` while others keep using the previous keys. |
| Replay caches | `InMemoryReplayCache` is a `ConcurrentHashMap`; `JdbcReplayCache` and `SetIfAbsentReplayCache` hold no locks in the library. |
| JMS proxy (transacted sessions) | Pending replay marks are guarded by a `ReentrantLock`. |
| Crypto (`PayloadProtector`) | Stateless per call, no `ThreadLocal` caches. Safe to share one instance across any number of threads. |

## Turning virtual threads on

**Spring Boot 4** (Java 21+): set `spring.threads.virtual.enabled=true`. Boot then runs servlet requests
(the REST filter), `@KafkaListener` and `@JmsListener` containers and `@Async` work on virtual threads.
No `mle.*` setting changes. On Java 17 the property is ignored.

**Without Spring**, give your own executors virtual threads, for example:

```java
ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor();        // your workers
container.getContainerProperties().setListenerTaskExecutor(virtualExecutor); // Spring Kafka, plain beans
jmsContainer.setTaskExecutor(virtualExecutor);                              // Spring JMS DefaultMessageListenerContainer
```

where `virtualExecutor` is a `SimpleAsyncTaskExecutor` with `setVirtualThreads(true)`. The Kafka
serializers and the JMS wrapper need no change: they run on whatever thread calls them.

## What to expect

- **Virtual threads help while waiting, not while computing.** Sign-then-encrypt is CPU work (about 1-3 ms
  per RSA private-key operation, see [benchmarks](../benchmarks/README.md)). Throughput is still bounded by
  cores; virtual threads let many requests wait on Vault, brokers and HTTP peers cheaply.
- **Pinning in other libraries.** JMS providers, JDBC drivers and Kafka clients may use `synchronized`
  internally. On Java 21-23 that can pin carriers inside those clients; Java 24+ removes most of it. To
  check your own application, record the JFR event `jdk.VirtualThreadPinned`, or on Java 21-23 start with
  `-Djdk.tracePinnedThreads=short`.

## Testing

```
./gradlew test                 # on the JDK that runs Gradle
./gradlew test -PtestJava=17   # on another installed JDK (Gradle toolchains)
```

Add JDKs Gradle cannot find with `-Porg.gradle.java.installations.paths=/path/to/jdk`.

On Java 21+ these tests run library code on many virtual threads and fail if JFR records pinning where
library code is the code that blocked (`io.mle.testing.VirtualThreads`, in core's test fixtures); on 17
they are skipped:

- `core`: `VirtualThreadTest` (protector with in-memory and JDBC replay caches),
  `VaultKeyProviderTest.slowAppRoleLoginOnVirtualThreadsLogsInOnceWithoutPinning`
- `kafka`: `VirtualThreadSerdeTest`, `KafkaContainerIT.springKafkaListenerOnVirtualThreads` (Docker)
- `mq`: `VirtualThreadJmsTest` (Spring listener container on virtual threads, transacted, duplicate detection)

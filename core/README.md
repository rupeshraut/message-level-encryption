# mle-core

Framework-agnostic payload protection with JWS and JWE (compact serialization) on Nimbus JOSE+JWT.
No Spring dependency. The REST, MQ and Kafka modules build on `io.mle.core.PayloadProtector`.

## Usage

```java
KeyProvider keys = KeyProviders.fromJwksFiles(Path.of("own.jwks.json"), Path.of("peer.jwks.json"));
MleSwitch toggle = new MleSwitch(true);

PayloadProtector protector = PayloadProtector.builder()
        .keyProvider(keys)
        .mode(ProtectionMode.SIGN_THEN_ENCRYPT)   // default
        .enabledWhen(toggle)                       // or .enabled(false)
        .inboundPolicy(InboundPolicy.REQUIRED)     // OPTIONAL during rollout
        .build();

String jose = protector.protect(payloadBytes, Map.of("x-correlation-id", id));
byte[] back = protector.unprotect(jose);
UnprotectedPayload full = protector.unprotectWithHeaders(jose); // + custom headers, signer kid
```

Interceptor contract: check `isEnabled()` and pass through when false; on inbound use
`acceptInbound(value)`, which applies the inbound policy. Failures throw `MleException` with a `Reason`.

## Defaults (first-version choices, change as needed)

| What | Default |
|---|---|
| Mode | Sign, then encrypt: JWS compact nested inside JWE, `cty: "JOSE"` |
| JWS alg | From signing key: RSA → PS256, EC → ES256/384/512 by curve, oct → HS256 |
| JWE alg | From encryption key: RSA → RSA-OAEP-256, EC → ECDH-ES+A256KW, oct → A256KW |
| JWE enc | A256GCM |
| Inbound allow list | PS*, RS*, ES*, HS*; RSA-OAEP-256/384/512, ECDH-ES*, A*KW, A*GCMKW, dir; A*GCM, A*CBC-HS*. RSA1_5, RSA-OAEP (SHA-1) and `none` rejected |
| Inbound mode | Must match the configured mode (no downgrade from sign+encrypt to sign-only) |
| Custom headers | Go in the inner JWS header (signed and encrypted) |
| Replay protection | Every message carries signed `iat` and `jti`. Inbound older than 5 min (+60 s skew), future-dated or without `iat` → `EXPIRED`. Duplicate `jti` → `REPLAYED`, only when a `ReplayCache` is set (in-memory, `JdbcReplayCache`, or `SetIfAbsentReplayCache` for Redis). Both checks can be overridden per route (`Route.maxMessageAge`, `Route.detectDuplicates`) |

## Keys

`KeyProvider` has four methods: own signing key, peer encryption key, peer verification key
(by header kid) and own decryption key (by header kid). Built-in:

- `JwkSetKeyProvider` with own and peer JWK sets (or `Supplier<JWKSet>` for reloading). Keeps
  several own keys so old kids still decrypt during rotation.
- `KeyProviders.fromJwks / fromJwksFiles / fromKeyStore` (PKCS12/JKS; alias = kid).
- `VaultKeyProvider` (package `io.mle.core.key.vault`): reads JWKS from HashiCorp Vault KV v2 (or v1)
  with a token or AppRole login, caches for 5 minutes, keeps the last good keys if Vault is down.
  Default layout: secret `secret/<path>` with fields `own-jwks` (private JWKS) and `peer-jwks`
  (partner's public JWKS); the peer keys can be in a separate secret. Uses only the JDK HttpClient.
- `HsmKeyProvider` (package `io.mle.core.key.hsm`): own private keys stay in a hardware security
  module, reached through PKCS#11 (Java's SunPKCS11) or the HSM vendor's JCA provider. Partner
  keys still come from JWKS, a trust store or Vault. See [docs/hsm.md](../docs/hsm.md).
- `KeyProviders.generateTestParties()` (alice/bob with crossed keys) and `generateForTesting()`
  (loopback). Tests only.

Ed25519/X25519 (OKP) keys are not supported yet; they need Google Tink on the classpath.

## Several partners (routes)

One application, many partners: the peer JWKS is a registry of every partner's public keys, and
`Routes` map each destination (Kafka topic, JMS queue/topic, URL, server path) to the partner kid
to encrypt to and the signing kids accepted from it. Replies are encrypted back to the requester.
Signers, encrypters and route lookups are cached. See [docs/multi-partner.md](../docs/multi-partner.md).

```java
PayloadProtector protector = PayloadProtector.builder()
        .keyProvider(keys)
        .routes(Routes.builder()
                .route(Route.kafkaTopic("payments.request").encryptTo("payments-enc-2026q4"))
                .route(Route.kafkaTopic("payments.response").acceptFrom("payments-sig-*"))
                .build())
        .build();
String jose = protector.protect(Destination.kafkaTopic("payments.request"), bytes);
```

## Spring Boot (module `spring`)

Set one key source:

```yaml
mle:
  enabled: true
  keys:
    vault:
      address: https://vault.example.com:8200
      token: ${VAULT_TOKEN}          # or role-id / secret-id for AppRole
      secret-path: mle/payments-service
      # peer-secret-path: mle/partners/acme
  replay:
    max-age: 5m
    clock-skew: 60s
    detect-duplicates: false   # true uses your ReplayCache bean (e.g. Redis) or an in-memory one
    # own-jwks: file:/etc/mle/own.jwks.json   # alternative: JWKS files
    # key-store.location / trust-store.location # alternative: PKCS12/JKS
```

## Java 17 and virtual threads

Compiled for Java 17; on Java 21+ a `PayloadProtector` (and the Vault key provider) can be shared by any
number of virtual threads without pinning carriers. See [virtual threads](../docs/virtual-threads.md).

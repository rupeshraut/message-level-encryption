# Security model and hardening (protocol v2)

This page describes what the library guarantees, which defaults changed after the December 2026
zero-trust review, and what to change when upgrading.

## What a protected message proves

With `SIGN_THEN_ENCRYPT` (the default), the receiver knows:

| Property | How |
|---|---|
| Only the intended recipient can read it | JWE to the recipient's public key (RSA-OAEP-256 or ECDH-ES), AES-GCM content |
| Who sent it | Inner JWS, verified with the partner key found by `kid` in the local registry only (`jku`, `x5u`, `jwk` headers are never followed) |
| It was meant for this recipient | Signed `rjkt`: RFC 7638 thumbprint of the key it was encrypted to |
| It was sent to this Kafka topic / JMS queue or topic | Signed `dst` (`KAFKA_TOPIC:orders`, `JMS_QUEUE:SETTLE.REQ`, ...) |
| A REST response answers this request | Signed `irt` = the client's `X-MLE-Request-Id` |
| It is fresh and not a replay | Signed `iat` (5 minute window) and `jti` (duplicate store) |

A mismatch of `rjkt`, `dst` or `irt` is rejected with reason `MISDIRECTED`.

Not covered: Kafka record keys and headers, JMS properties, HTTP headers, URLs and query strings.
Do not put sensitive data there. MLE does not authenticate requests without a body (GET, DELETE):
use mTLS or OAuth for callers.

## Defaults that changed

| Area | Before | Now |
|---|---|---|
| On/off switches (`mle.enabled`, `mle.rest.enabled`, route `enabled`) | Off also accepted clear inbound payloads | Off only stops *outbound* protection. Clear inbound needs `inbound-policy: optional` |
| REST client | Clear responses accepted | A clear 2xx response to a protected call is rejected under REQUIRED |
| Allowed algorithms | Included HS*, A*KW, A*GCMKW, dir, A*CBC-HS* | PS/RS/ES, RSA-OAEP-256/384/512, ECDH-ES(+A*KW), A*GCM. Add others with `mle.allowed-algorithms.*` |
| Duplicate detection (Spring) | Off | On, `duplicate-marking: auto` (after processing on Kafka/JMS, on receive for REST) |
| Binding | None | `rjkt` and `dst` sent and required (`mle.require-binding`) |
| Routes with accept-from | Unrouted destinations accepted any partner | Once any route has accept-from, unrouted destinations and routes without accept-from accept no one (`mle.strict-routes`). Use `accept-from: "**"` to accept every partner |
| JMS inbound route | From the message's JMSDestination header | From the queue or topic the consumer subscribed to |
| REST server paths | Raw request URI | Normalized servlet path (fixes `/actuator/..;/x` bypass) |
| Vault | `http://` allowed, stale keys kept forever | https required (`allow-insecure` for local dev), keys fail closed after `max-staleness` (24h) |
| Error responses | Container error pages in clear | `sendError` bodies dropped inside the filter; set `server.error.include-message=never` too |

## Upgrading

1. Upgrade every party at the same time, or set `mle.require-binding=false` on receivers until all
   senders run this version. Mismatches are rejected either way.
2. Kafka topics renamed between sender and receiver (MirrorMaker prefixes) and MQ remote queue
   definitions: set `mle.bind-destination=false`, or per route `bind-destination: false`. Spring Kafka
   retry and dead-letter topics (`-retry`, `-retry-N`, `-dlt`, `.DLT`) are accepted automatically; an IBM
   MQ backout queue needs `bind-destination: false` on its route.
3. Multi-partner apps: give every inbound route an `accept-from` list.
4. Shared-secret partners: add their algorithms to `mle.allowed-algorithms.jws/jwe`.
5. DLT reprocessing routes: keep `detect-duplicates: false`, as before.
6. JDK HttpClient: switch to `mle.call(uri)` to get response binding.

## Partner key trust

Write access to `peer-jwks` (Vault) is enough to impersonate a partner unless you add a `PeerKeyPolicy`:

```yaml
mle:
  keys:
    pinned-thumbprints:
      payments-sig-2026q4: NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs   # from mle-keytool import
      payments-enc-2026q4: ...
    peer-trust-anchors: classpath:venafi-issuing-ca.pem               # x5c must chain to it
```

Pins live in reviewed application config, apart from Vault. With pins set, an unpinned kid is not
trusted. JWK `exp`/`nbf` and the leaf certificate's validity are always checked at time of use.
Certificate revocation is not checked.

## Keys in an HSM

```yaml
mle:
  keys:
    key-store:
      pkcs11-config: /etc/mle/luna.cfg      # SunPKCS11 config (library=..., slot=...)
      password: ${HSM_PIN}
    trust-store:
      location: file:/etc/mle/partners.p12
```

Each private key needs a certificate entry; the alias is the kid. Signing (PS256/RS256 with RSA keys,
ES256/384 with EC keys) and ECDH-ES decryption with EC keys run inside the device and are tested
against SoftHSM 2. The JDK's SunPKCS11 provider has no RSA-OAEP, so RSA encryption keys in an HSM need
the vendor's JCA provider (Luna, nShield) registered; otherwise use EC encryption keys.

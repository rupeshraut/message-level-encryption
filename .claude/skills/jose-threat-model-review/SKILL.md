---
name: jose-threat-model-review
description: Zero-trust security review of any JWE/JWS/JWT code (Nimbus, jose4j, jjwt, node-jose, PyJWT, etc.): finds crypto, key, binding, replay and fail-open flaws and reports findings with fixes.
---

# JOSE zero-trust threat model review

Review code that creates or consumes JWE, JWS or JWT and report real, exploitable weaknesses with fixes. Assume the network, brokers, proxies, gateways and partners are hostile. Read the code; do not trust comments or docs.

## 1. Scope the target
- Find every JOSE entry point: grep for the library (e.g. `com.nimbusds.jose`, `org.jose4j`, `io.jsonwebtoken`, `jose`, `jwt`, `JWEObject`, `JWSObject`, `SignedJWT`, `decrypt(`, `verify(`, `parse(`).
- Map each transport: REST filters/interceptors/clients, Kafka serializers/interceptors, JMS/MQ, gRPC, files.
- Draw the data flow: who signs, who encrypts, to whom, which keys, where keys come from, and where plaintext exists.
- List trust boundaries and the assets (private keys, vault tokens, plaintext payloads, replay store).

## 2. Checklist (verify each against code, cite file:line)

**Algorithms and parsing**
- Algorithm allow-list fixed by the receiver, never taken from the header. `alg: none` rejected. No HS*/RS* confusion (public key used as HMAC secret).
- `dir`/symmetric algs rejected when asymmetric is expected. RSA1_5 avoided; prefer RSA-OAEP-256 / ECDH-ES(+KW) and A256GCM.
- `jku`, `x5u`, `jwk`, `x5c` header keys ignored unless pinned. `kid` never used in paths, SQL or URLs unsanitised.
- `crit` headers handled; compressed (`zip`) input bounded (decompression bombs). Max input size enforced before parsing.
- ECDH-ES: invalid-curve points rejected (library version current).

**Sign/encrypt composition**
- Order is explicit (sign-then-encrypt for confidentiality + origin). Inner JWS verified after decryption; outer and inner `kid`/issuer consistent.
- Signature covers recipient, destination (topic/queue/URL/path), content type, `iat`, `jti`. Otherwise a valid message can be forwarded to another app or topic.
- Verification failure, decryption failure and missing protection all reject; no catch-and-continue.

**Fail-closed behaviour**
- Plaintext accepted only under an explicit, audited OPTIONAL policy. Disabling outbound protection must not make inbound accept plaintext.
- Clients reject plaintext responses to protected requests.
- Servlet/filter mappings cannot be bypassed (path traversal like `/..;/`, `;` matrix params, encoded slashes, trailing slash, case, alternate dispatchers, actuator paths).
- Kafka: no ProducerInterceptor that swallows exceptions and sends plaintext. Errors surface.
- Runtime toggles cannot be flipped by untrusted input; changes are logged.

**Keys and trust**
- Private keys from vault/HSM/KMS, never in source, images or logs. Vault tokens short-lived; refresh failures keep last good keys but alert.
- Partner public keys pinned by thumbprint, with per-route allow-lists (deny by default). Route/partner selection never driven by a sender-controlled header alone.
- Separate signing and encryption keys; `use`/`key_ops` checked. Rotation supports overlapping kids; expired certs rejected.

**Replay and freshness**
- `iat`/`exp` checked with bounded skew; `jti` duplicate detection, shared across instances where needed; marking happens after successful processing or is consistent with redelivery.

**Leakage and errors**
- No plaintext, keys or full tokens in logs, metrics, exceptions, DLTs. Errors to callers use stable codes without oracle detail (padding/MAC distinctions).
- Metadata not protected (Kafka keys/headers, JMS properties, URLs, query strings) is called out.

**Concurrency and dependencies**
- Shared JOSE objects thread-safe or per-use; caches bounded; no pinning/locks on virtual threads around I/O.
- Library versions checked against known CVEs.

## 3. Verify
- For each suspected issue, prove it: write a failing test or a minimal reproducer when feasible (crafted header, forwarded message, bypass URL). Mark unproven items as "suspected".
- Run the existing test suite before and after any fix.

## 4. Report
Produce a report with:
1. Summary: overall verdict, counts by severity.
2. Scope and data-flow diagram (text or mermaid), trust boundaries, assets.
3. Findings table: ID, title, severity (Critical/High/Medium/Low/Info), STRIDE category, location (file:line), exploit scenario, fix, status (proven/suspected).
4. Residual and operational risks outside the code (key custody, partner onboarding, config).
5. Prioritised fix list. Flag fixes that change defaults or the wire format as needing owner approval.

Do not change code unless asked. If asked to fix, do it on a branch with a test per finding.

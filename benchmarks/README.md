# benchmarks

JMH benchmarks for `PayloadProtector.protect` (sender) and `unprotect` (receiver). The module is opt-in:
it is only included when the `benchmarks` Gradle property is set, so `./gradlew build` never resolves the
JMH plugin or runs anything here.

```bash
./gradlew -Pbenchmarks :benchmarks:jmh
# only one method, or a subset of params:
./gradlew -Pbenchmarks :benchmarks:jmh -Pjmh.includes='ProtectorBenchmark.unprotect'
```

Results go to `benchmarks/build/results/jmh/results.json`. A full run (36 benchmarks) takes about 10 minutes.

Parameters (`ProtectorBenchmark`):

| Param | Values |
|---|---|
| `keys` | `RSA_3072` (PS256 + RSA-OAEP-256 / A256GCM, the defaults for RSA keys), `RSA_2048` (same algorithms), `EC_P256` (ES256 + ECDH-ES / A256GCM) |
| `mode` | `SIGN_THEN_ENCRYPT` (default), `ENCRYPT_ONLY` |
| `size` | 1 KB, 10 KB, 100 KB JSON payloads |

Separate signing and encryption keys are used, as in production. Replay cache is off (the default).

## Reference results (Dec 2026)

Single thread, average time per call. ops/s is per core (1000 / ms). Run on a shared cloud VM:
4 vCPU Intel Xeon @ 2.1 GHz, OpenJDK 21.0.13, Nimbus 10.11.1, 1 fork, 3×2 s warmup, 5×2 s measurement.
Error bars are around ±15%, so treat differences under 20% as noise. Dedicated hardware will be faster.

| Keys | Mode | Payload | protect ms/op | protect ops/s | unprotect ms/op | unprotect ops/s |
|---|---|---|---:|---:|---:|---:|
| RSA-3072 | SIGN_THEN_ENCRYPT | 1 KB | 2.92 | 343 | 2.79 | 359 |
| RSA-3072 | SIGN_THEN_ENCRYPT | 10 KB | 3.25 | 307 | 3.21 | 312 |
| RSA-3072 | SIGN_THEN_ENCRYPT | 100 KB | 5.08 | 197 | 6.31 | 159 |
| RSA-3072 | ENCRYPT_ONLY | 1 KB | 0.10 | 10,354 | 2.75 | 364 |
| RSA-3072 | ENCRYPT_ONLY | 10 KB | 0.17 | 5,859 | 2.90 | 345 |
| RSA-3072 | ENCRYPT_ONLY | 100 KB | 0.97 | 1,034 | 3.97 | 252 |
| RSA-2048 | SIGN_THEN_ENCRYPT | 1 KB | 1.06 | 943 | 0.98 | 1,020 |
| RSA-2048 | SIGN_THEN_ENCRYPT | 10 KB | 1.36 | 735 | 1.27 | 788 |
| RSA-2048 | SIGN_THEN_ENCRYPT | 100 KB | 3.13 | 319 | 4.18 | 239 |
| RSA-2048 | ENCRYPT_ONLY | 1 KB | 0.06 | 16,749 | 0.88 | 1,131 |
| RSA-2048 | ENCRYPT_ONLY | 10 KB | 0.14 | 7,341 | 1.04 | 963 |
| RSA-2048 | ENCRYPT_ONLY | 100 KB | 0.92 | 1,087 | 2.25 | 443 |
| EC-P256 | SIGN_THEN_ENCRYPT | 1 KB | 1.31 | 762 | 1.55 | 646 |
| EC-P256 | SIGN_THEN_ENCRYPT | 10 KB | 1.48 | 677 | 1.84 | 544 |
| EC-P256 | SIGN_THEN_ENCRYPT | 100 KB | 3.51 | 285 | 4.66 | 214 |
| EC-P256 | ENCRYPT_ONLY | 1 KB | 1.09 | 913 | 0.83 | 1,201 |
| EC-P256 | ENCRYPT_ONLY | 10 KB | 1.08 | 923 | 1.03 | 973 |
| EC-P256 | ENCRYPT_ONLY | 100 KB | 1.94 | 515 | 2.20 | 455 |

What the numbers say:

- **RSA-3072 private-key operations cost about 2.7–2.9 ms** (signing on the sender, decryption on the
  receiver), so sign-then-encrypt tops out around 300–360 small messages per second per core on each side.
  Public-key operations (encrypt, verify) are cheap: about 0.1 ms.
- **RSA-2048 is about 3× cheaper** than RSA-3072 on private-key operations (about 0.9–1.0 ms).
- **EC P-256 is not 5–10× cheaper end to end in Java.** ECDSA signing is fast (about 0.2 ms), but ECDH-ES
  needs scalar multiplications on *both* sides (ephemeral key on the sender, shared secret on the receiver)
  and ECDSA verify costs about 0.7 ms. Overall EC is about 2× cheaper than RSA-3072 for sign-then-encrypt and
  roughly the same as RSA-2048. Its sender cost is higher than RSA's for encrypt-only.
- **Payload size matters past ~10 KB.** At 100 KB, base64, AES-GCM and the nested JWS-in-JWE encoding add
  2–3.5 ms on top of the key operations, whatever the key type.

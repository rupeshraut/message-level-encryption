# Keys in an HSM

`HsmKeyProvider` keeps this application's **own private keys** (signing and decryption) in a
hardware security module. Signing and the private-key step of decryption run inside the HSM; the
application only holds a key handle, so a memory dump or a stolen pod cannot leak the key.
JWS and JWE messages look exactly the same, so partners see no difference.

Partner public keys don't need an HSM. They still come from a JWKS file, a trust store or Vault.

## How it works

- The HSM is reached through a JCA `KeyStore`: Java's built-in **SunPKCS11** provider works with any
  PKCS#11 HSM (Thales Luna, Entrust nShield, Utimaco, AWS CloudHSM, YubiHSM, SoftHSM). A vendor JCA
  provider (e.g. `LunaProvider`) also works.
- Each private key needs **its certificate stored next to it** (same CKA_ID). SunPKCS11 does not list
  a private key without one. With the CSR route this is the normal end state: generate the key pair
  in the HSM, send the CSR to Venafi, import the signed certificate into the HSM.
- The key's **alias (PKCS#11 label) is its kid**, e.g. `orders-sig-t1`, `orders-enc-t1`.
- The **key use** comes from the certificate's key usage (digitalSignature, or keyEncipherment /
  keyAgreement), or else from the kid (`-sig-` / `-enc-`).
- `refresh()` re-reads the token after a rotation adds a new key and certificate.

## Algorithm support (tested with SoftHSM2 and SunPKCS11 on JDK 21)

| Operation | Algorithm | Works with SunPKCS11 | Notes |
|---|---|---|---|
| Sign | PS256 (default) | Yes | CKM_SHA256_RSA_PKCS_PSS |
| Sign | ES256 | Yes | CKM_ECDSA |
| Decrypt | **RSA-OAEP-256 (default)** | **With a workaround** | See below |
| Decrypt | ECDH-ES (+A128/192/256KW) | Yes, if the HSM allows it | Key needs CKA_DERIVE; the derived secret must be readable, because the JOSE key derivation (Concat KDF) runs in software |
| Decrypt | RSA1_5 | Yes | Not allowed inbound by default |

### RSA-OAEP-256

Java's SunPKCS11 provider has **no OAEP cipher at all** (still true on JDK 21), even though most
HSMs support CKM_RSA_PKCS_OAEP. `oaep-mode` picks what to do:

- `auto` (default): use the provider's own OAEP cipher if it has one (vendor providers usually do),
  otherwise `raw-rsa`.
- `raw-rsa`: the HSM does the raw RSA private-key operation (CKM_RSA_X_509) and the library removes
  the OAEP padding (RFC 8017) in software. The **private key still never leaves the HSM**. Ask your
  HSM team whether CKM_RSA_X_509 is allowed for decryption keys: some FIPS policies turn it off.
- `native`: only the provider's OAEP cipher. Use it with a vendor provider when raw RSA is forbidden.

If neither works with your HSM, the options are the vendor's JCA provider, or ECDH-ES keys.

## Configuration

Plain Java:

```java
KeyProvider keys = HsmKeyProvider.builder()
        .pkcs11Config("/etc/mle/pkcs11.cfg")           // or "--name=hsm\nlibrary=...\nslot=0"
        .pin(System.getenv("HSM_PIN").toCharArray())
        .signingKeyId("orders-sig-t1")
        .peerKeys(JWKSet.load(new File("/etc/mle/partners.jwks.json")))
        .build();
```

Spring Boot (`spring` module):

```yaml
mle:
  keys:
    signing-key-id: orders-sig-t1
    encryption-key-id: bank-enc-t1          # default partner, routes can override
    peer-jwks: file:/etc/mle/partners.jwks.json   # or trust-store.*, or vault.* with peer-secret-path
    hsm:
      enabled: true
      library: /opt/safenet/lunaclient/lib/libCryptoki2_64.so
      slot: 0                               # or slot-list-index, or config: /etc/mle/pkcs11.cfg
      pin: ${HSM_PIN}
      key-ids: [orders-sig-t1, orders-enc-t1]   # optional; startup fails if one is missing
      oaep-mode: auto                       # auto | native | raw-rsa
      # provider: LunaProvider              # a vendor JCA provider instead of SunPKCS11
      # key-store-type: Luna
```

When `mle.keys.hsm.enabled` is true, the other own-key sources (`own-jwks`, `key-store`, Vault
`own-jwks`) are ignored.

A SunPKCS11 config file looks like this:

```
name = hsm
library = /opt/safenet/lunaclient/lib/libCryptoki2_64.so
slot = 0
```

## Testing without an HSM

The tests use [SoftHSM2](https://github.com/softhsm/SoftHSMv2), a software PKCS#11 token
(`apt install softhsm2` or `brew install softhsm`). When it is installed, `./gradlew test` runs the
HSM tests in `core` and `spring`; otherwise they are skipped.

## Not covered yet

- `mle-keytool` cannot yet generate a key pair inside an HSM and write the CSR from it. Use the HSM
  vendor's tools (or `pkcs11-tool` and OpenSSL's PKCS#11 provider) for that, then import the signed
  certificate under the same label.
- Reconnecting after the HSM restarts depends on the provider; SunPKCS11 may need an application restart.
- Only RSA and EC P-256/384/521 keys. Tested against SoftHSM2 only, not a real HSM.

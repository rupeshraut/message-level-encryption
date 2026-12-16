# MLE key and certificate generation guide

Last checked 2026-12-13. New to CSRs and kids? Start with [How it works](#how-it-works-keys-csrs-certificates-and-kids). Shared copy: [Claude Doc](https://claude.ai/artifact/5s4ApQKhjU5Rg3sR886ERs). CLI reference: [keytool README](../keytool/README.md).

## Overview

Every application gets two key pairs per environment, one for signing (JWS) and one for encryption (JWE), and both are signed by Venafi through a CSR. Private keys are created on a trusted machine or pipeline runner, go straight into Vault as JWKS, and never pass through Venafi or the CA. All three options below follow that CSR route; they differ only in which tool makes the key and CSR.

### Key naming (kid)

The kid is `<app>-sig-<suffix>` or `<app>-enc-<suffix>`, for example `orders-sig-2026q4`. The same string is the certificate CN, the JWKS `kid` and the PKCS12 alias. A new suffix means a new key, which is how rotation works. Never reuse a kid for a different key.

### Separate keys and key usage

| Key | Library default | EC alternative | Certificate key usage |
| --- | --- | --- | --- |
| `<app>-sig-<suffix>` | RSA 3072, PS256 | P-256, ES256 | digitalSignature |
| `<app>-enc-<suffix>` | RSA 3072, RSA-OAEP-256 | P-256, ECDH-ES+A256KW | keyEncipherment (EC: keyAgreement) |

Keeping the two apart means a leaked decryption key cannot forge signatures, and each can be rotated on its own schedule.

### Per environment

Run the flow once per app in each of dev, test and prod, with a separate Venafi zone (policy folder) per environment, for example `Certificates\MLE\prod`, and a separate Vault path such as `secret/mle/orders` in each environment's Vault. Keys are never copied between environments.

### What every option ends with

- `<app>-own.jwks.json`: private keys, stored in Vault field `own-jwks`.
- `<app>-public.jwks.json` or the two PEM certs: sent to partners.
- Partners' public keys, stored in Vault field `peer-jwks`.

The library's Vault key provider reads only JWKS, so every option needs a JWKS step. OpenSSL and vcert cannot write JWKS; use `mle-keytool complete` or `mle-keytool import` for that one step.

## How it works: keys, CSRs, certificates and kids

This section explains the concepts behind the steps in the options below. Read it once before your first setup.

### Private key, public key, CSR and certificate

Each key pair has one private key and one matching public key. A CSR and a certificate are two wrappers around that same public key; neither ever contains the private key.

| Item | Holds | Who has it | Secret? |
| --- | --- | --- | --- |
| Private key (`<kid>-key.pem`, then `own-jwks` in Vault) | The private half of the pair | Only your app | Yes |
| CSR (`<kid>.csr`) | Your public key, the subject (`CN=<kid>`), the requested key usage, and a signature made with your private key | You and Venafi | No |
| Certificate (`<kid>-cert.pem`, `x5c` in the JWKS) | The same public key and subject, plus issuer, serial, validity dates and key usage, signed by the CA | You, Venafi and partners | No |
| Public JWKS (`<app>-public.jwks.json`) | The public key with its `kid`, `use` and the cert chain in `x5c` | You and partners (their `peer-jwks`) | No |

A decoded encryption CSR looks like this (`openssl req -in orders-enc-2026q4.csr -noout -text -verify`, modulus and signature shortened):

```text
verify OK
Certificate Request:
    Data:
        Version: 1 (0x0)
        Subject: CN=orders-enc-2026q4, OU=Payments, O=Acme, C=US
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (3072 bit)
                Modulus: 00:c4:1f:...        <- your public key
                Exponent: 65537 (0x10001)
        Requested Extensions:
            X509v3 Key Usage: critical
                Key Encipherment
    Signature Algorithm: sha256WithRSAEncryption
    Signature Value: 5a:91:...               <- made with your private key
```

`verify OK` means the signature matches the public key inside the CSR, which proves you hold the private key without revealing it. The signing CSR is the same except for `CN=orders-sig-2026q4` and `Digital Signature`.

### What Venafi does with a CSR

Venafi does not create a public key. It takes the one in your CSR and wraps it in a certificate signed by your company CA:

1. Read the CSR and take out the public key and subject.
2. Check the CSR signature against that public key (proof of possession).
3. Apply the zone policy: allowed key size, key usage, validity (for example one year), serial number and issuer.
4. Sign subject + your public key + those fields with the CA's private key.
5. Return `<kid>-cert.pem` and the CA chain.

```text
CSR:  subject + your public key + signed by YOUR private key
Cert: subject + your public key + validity + issuer + key usage + signed by the CA
```

The public key that `mle-keytool csr` generated and the one in the certificate are byte for byte the same. `mle-keytool complete` checks exactly that before it writes the JWKS.

**Why go through Venafi at all:**

- **Proof of origin.** The CA vouches that the key belongs to `orders-enc-2026q4`, so a partner can tell your key from a fake one.
- **Governance.** Zone policy enforces key size, usage and validity. Venafi keeps an inventory of every MLE key, alerts before expiry and keeps an audit trail, which payment and PCI audits expect.
- **Revocation.** If a key leaks, its certificate can be revoked.

Venafi never sees your private key and plays no part at runtime: messages never touch it.

**Current gap:** the library trusts a partner key because its `kid` is pinned in your `peer-jwks`. It does not yet validate the `x5c` chain against your CA or check revocation at runtime. Until that is added, the CA signature gives you governance and a checked hand-over of keys, not runtime trust. Check partner certificates against the CA when you import them (`openssl verify -CAfile ca.pem partner-cert.pem`). A partner's bare public key (imported with `--public-key`) has no certificate at all, so the thumbprint check with the partner is the only proof of origin.

### Which key is used for what (JWS vs JWE)

Every app has two key pairs: one for signing (JWS) and one for encryption (JWE). When app A sends a message to app B:

| Step | Key | Whose | Selected by |
| --- | --- | --- | --- |
| 1. Sign the payload (JWS, PS256) | Signing **private** key | A | `mle.keys.signing-key-id` on A |
| 2. Encrypt the signed payload (JWE, RSA-OAEP-256 + A256GCM) | Encryption **public** key | B | `mle.keys.encryption-key-id` on A |
| 3. Decrypt | Encryption **private** key | B | `kid` in the JWE header |
| 4. Verify the signature | Signing **public** key | A | `kid` in the JWS header |

The rule: you sign and decrypt with your own private keys, and you encrypt to and verify with the partner's public keys. A response reverses the roles. Only public keys are ever exchanged.

### Where the kid appears

The kid is the name that ties a private key, its CSR, its certificate and its JWK together. It appears in four places:

1. **CSR and certificate:** the CN, `CN=orders-enc-2026q4`. Nothing reads it at runtime; it is a label, and `mle-keytool import` uses it as the default kid for partner certs.
2. **JWKS files:** the `kid` field of each key.

    ```json
    {"keys":[{"kty":"RSA","kid":"orders-enc-2026q4","use":"enc","n":"...","e":"AQAB","x5c":["MIID..."]}]}
    ```

3. **Message headers,** in the clear on every message:
    - outer JWE header, the receiver's encryption kid: `{"alg":"RSA-OAEP-256","enc":"A256GCM","cty":"JOSE","kid":"payments-enc-2026q4"}`
    - inner JWS header (inside the encryption), the sender's signing kid, with the replay fields: `{"alg":"PS256","kid":"orders-sig-2026q4","iat":...,"jti":"..."}`
4. **Configuration:** `mle.keys.signing-key-id` (your signing kid) and `mle.keys.encryption-key-id` (the partner's encryption kid). Both are optional when the JWKS holds only one key of that use.

Kids are public. Knowing one gives no access.

### How the code selects keys by kid

App code never handles a kid; the core module does it.

- **Sending** (`JosePayloadProtector`): the JWS header gets the signing key's kid and the JWE header gets the partner encryption key's kid (`.keyID(key.getKeyID())`).
- **Receiving** (`JwkSetKeyProvider`): the receiver reads the kid from the JWE header and picks that key from `own-jwks` to decrypt, then reads the kid from the JWS header and picks that key from `peer-jwks` to verify.
- **Checks:** an unknown kid fails with `KEY_NOT_FOUND`. A key whose JWK `use` does not match (a `sig` key offered for decryption, say) is also rejected. With no kid in the header or config, the provider uses the single key of that use and fails if there are several.
- **Result of a failure:** REST answers 400, the Kafka deserializer throws `SerializationException` (route it to your error handler or DLT), and the JMS wrapper throws `JMSException`.
- **Key loading:** `VaultKeyProvider` reads `own-jwks` and `peer-jwks` from Vault and re-reads them every 5 minutes (`mle.keys.vault.refresh-interval`), so new kids need no restart.

Because every message names its keys, old and new kids can be loaded side by side during rotation and each message still finds the right key.

### Who owns a kid

The owner of the private key names its kid and publishes it with the public key.

- Your signing kid (`orders-sig-2026q4`) and your encryption kid (`orders-enc-2026q4`) are yours. You put your signing kid in your JWS headers; partners put your encryption kid in the JWE headers of messages they send you.
- A partner's kids are theirs. You only load them from their public JWKS into your `peer-jwks`.
- So a message from A to B carries A's signing kid and B's encryption kid.

Kids must be unique within one `peer-jwks`; the `<app>-` prefix handles that if app names are unique (for example, taken from your service registry). A kid is never reused for a different key.

### When to send CSRs to Venafi

Send CSRs right after `mle-keytool csr` and before `complete`, every time you need a new key pair:

| Event | New CSRs? |
| --- | --- |
| First setup of an app, once per environment | Yes |
| Rotation, about 30 days before the certs expire | Yes, with a new suffix |
| Suspected key leak | Yes, at once; revoke the old certs in Venafi |
| New partner | No. Send them your existing public JWKS |
| Partner rotates their keys | No. Import their new public keys |

### Rotation means new keys and a new kid

`mle-keytool csr` always generates fresh key pairs, so a new CSR means new private keys, a new kid and the full flow again (see [Rotation](#rotation)). That is deliberate: fresh keys limit the damage if an old one ever leaked. With a one-year validity it happens about once a year per app per environment.

To keep it painless:

1. **Automate it (recommended).** One scheduled pipeline job per app runs `csr`, `vcert enroll`, `complete`, `vault kv patch` and publishes the public JWKS. Venafi's expiry alerts can trigger it.
2. **Publish your public JWKS at a URL** so partners pick up new kids without an email exchange. The library cannot fetch a JWKS URL yet; that would be a small addition.
3. **Re-certify the same key only for an urgent expiry.** A new CSR from the existing key (`openssl req -new -key <kid>-key.pem -out <kid>.csr -subj "/CN=<kid>..."`) keeps the kid, so partners need nothing, but the key never changes, which auditors may not accept for payments. `mle-keytool csr` cannot do this; it always makes new keys.

### Choosing algorithms for payments

Use sign + encrypt for payments, with RSA-3072 (default) or EC P-256. Measured with the project's JMH benchmarks on a 2.1 GHz VM ([PR #1](https://github.com/rupeshraut/message-level-encryption/pull/1)):

| Option | Strength | Cost per side, small message | Fit for payments |
| --- | --- | --- | --- |
| RSA-3072, sign + encrypt (default) | 128-bit | about 2.8 ms per private-key operation, about 350 messages/s per core | Yes. Supported by every partner, HSM and Venafi |
| EC P-256, sign + encrypt (`--ec`) | 128-bit | about 2x cheaper than RSA-3072 end to end | Yes. Check that partners support ECDH-ES |
| RSA-2048, sign + encrypt | 112-bit | about 1 ms | Avoid. NIST disallows it after 2030 |
| Encrypt only, any key | n/a | sender skips its private-key operation | No. Without a signature anyone with your public key can forge a message |

A 100 KB payload adds about 2 to 3.5 ms with any key type. The signature is what proves a payment came from the partner unchanged, and with the signed `iat` and `jti` it also blocks replays.

## Option 1: mle-keytool (recommended)

The project's CLI makes both keys and CSRs in one command, then checks the signed certs and writes the JWKS files. It needs Java 17 and the Gradle build.

**0. Build the tool once**

```bash
./gradlew :keytool:installDist
export PATH=$PWD/keytool/build/install/mle-keytool/bin:$PATH
mle-keytool help
```

**1. Create keys and CSRs.** Private keys are written with mode 600 and stay in this folder.

```bash
APP=orders; SUFFIX=2026q4; ENV=prod
mkdir -p keys/$ENV && cd keys/$ENV
mle-keytool csr --app $APP --suffix $SUFFIX --subject "OU=Payments,O=Acme,C=US"
# add --ec for P-256 keys instead of RSA 3072
```

This writes `orders-sig-2026q4-key.pem`, `orders-sig-2026q4.csr`, `orders-enc-2026q4-key.pem` and `orders-enc-2026q4.csr`. The CSRs request digitalSignature (sig) and keyEncipherment (enc, or keyAgreement with `--ec`). `--suffix` defaults to the current quarter; `--out DIR` writes elsewhere.

**2. Have Venafi sign both CSRs** (see Option 3 for login and zone details):

```bash
for USE in sig enc; do
  KID=$APP-$USE-$SUFFIX
  vcert enroll -u $VENAFI_URL -t $TPP_TOKEN -z "Certificates\\MLE\\$ENV" \
    --csr file:$KID.csr --cert-file $KID-cert.pem --chain-file $KID-chain.pem
done
```

Any CA works if it returns `<kid>-cert.pem` (and optionally `<kid>-chain.pem`) in the same folder.

**3. Pair certs with keys and write JWKS**

```bash
mle-keytool complete --app $APP --suffix $SUFFIX
# add --p12 --password ... (or MLE_P12_PASSWORD) if you also want <kid>.p12 files
```

`complete` fails if a cert does not match its key or is not valid yet or any more. It warns if the key usage is wrong or the cert expires within 30 days. It writes `orders-own.jwks.json` (private, mode 600) and `orders-public.jwks.json` (for partners). Each JWK carries the cert chain in `x5c`.

**4. Continue with** Vault storage, partner exchange and cleanup below.

## Option 2: plain OpenSSL

Use this when you want full control of the CSR, or cannot run Java on the key machine. It needs OpenSSL 1.1.1 or later (`-addext`). The commands were checked with OpenSSL 3.0.

**1. Create the keys and CSRs.** Name files exactly as below so `mle-keytool complete` can pick them up later.

```bash
APP=orders; SUFFIX=2026q4; ENV=prod
SUBJ="/OU=Payments/O=Acme/C=US"
umask 077

# signing (JWS)
openssl req -new -newkey rsa:3072 -noenc \
  -keyout $APP-sig-$SUFFIX-key.pem -out $APP-sig-$SUFFIX.csr \
  -subj "/CN=$APP-sig-$SUFFIX$SUBJ" \
  -addext "keyUsage=critical,digitalSignature"

# encryption (JWE)
openssl req -new -newkey rsa:3072 -noenc \
  -keyout $APP-enc-$SUFFIX-key.pem -out $APP-enc-$SUFFIX.csr \
  -subj "/CN=$APP-enc-$SUFFIX$SUBJ" \
  -addext "keyUsage=critical,keyEncipherment"
```

On OpenSSL 1.1.1 use `-nodes` instead of `-noenc`. For EC keys use `-newkey ec -pkeyopt ec_paramgen_curve:P-256`, and `keyAgreement` instead of `keyEncipherment` on the enc key. Keys are written unencrypted as PKCS#8 (`BEGIN PRIVATE KEY`), which is what `mle-keytool` reads; `umask 077` keeps them readable only by you.

**2. Check the CSRs**

```bash
for USE in sig enc; do
  openssl req -in $APP-$USE-$SUFFIX.csr -noout -verify -subject
  openssl req -in $APP-$USE-$SUFFIX.csr -noout -text | grep -A1 "Key Usage"
done
```

**3. Have Venafi sign them** with `vcert enroll --csr file:` (Option 3, step 3). Save the results as `<kid>-cert.pem` and `<kid>-chain.pem` next to the keys.

**4. Confirm each cert matches its key.** The two hashes must be equal, the dates current and the key usage right.

```bash
for USE in sig enc; do
  KID=$APP-$USE-$SUFFIX
  openssl x509 -in $KID-cert.pem -noout -pubkey | openssl sha256
  openssl pkey -in $KID-key.pem -pubout | openssl sha256
  openssl x509 -in $KID-cert.pem -noout -subject -enddate -ext keyUsage
done
```

**5. Turn the result into JWKS.** OpenSSL cannot write JWKS, and the Vault key provider only reads JWKS. Because the files already follow the `<kid>-key.pem` / `<kid>-cert.pem` / `<kid>-chain.pem` names, one command does it (and repeats the checks from step 4):

```bash
mle-keytool complete --app $APP --suffix $SUFFIX
```

The tool can run on another trusted machine if you copy the folder there; it makes no network calls.

**Without mle-keytool at all**, bundle a PKCS12 per key (the alias is the kid) and load it from a file with `mle.keys.key-store.*` (Spring) or `KeyProviders.fromKeyStore` (plain Java). This skips Vault: the library's Vault provider does not read PKCS12.

```bash
for USE in sig enc; do
  KID=$APP-$USE-$SUFFIX
  openssl pkcs12 -export -inkey $KID-key.pem -in $KID-cert.pem \
    -certfile $KID-chain.pem -name $KID -out $KID.p12
done
```

**6. Continue with** Vault storage, partner exchange and cleanup below.

## Option 3: Venafi vcert

`vcert enroll --csr local` makes the key and CSR on your machine and sends only the CSR, so it is still the CSR route in one command. `--csr file:` instead submits a CSR made by Option 1 or 2. Venafi TPP is now sold as CyberArk Certificate Manager, Self-Hosted, and TLS Protect Cloud as Certificate Manager, SaaS; the vcert flags are the same. Flags below follow the current [vcert Self-Hosted CLI guide](https://github.com/Venafi/vcert/blob/master/README-CLI-PLATFORM.md) and [SaaS CLI guide](https://github.com/Venafi/vcert/blob/master/README-CLI-CLOUD.md).

**1. Get a token** (Self-Hosted / TPP, once per environment)

```bash
vcert getcred -u $VENAFI_URL --username $VENAFI_USER --password "$VENAFI_PASS" \
  --client-id mle-keys --format json > token.json
export TPP_TOKEN=$(jq -r .access_token token.json)
```

`--client-id` must match an API integration your Venafi admin created (default `vcert-cli`); the default scope `certificate:manage,revoke;` is enough. For SaaS, skip this and pass `-k $VENAFI_API_KEY` instead of `-u ... -t ...`.

**2. Enroll both certs with a local key**

```bash
APP=orders; SUFFIX=2026q4; ENV=prod
ZONE='Certificates\MLE\'$ENV        # SaaS: "<Application>\<Issuing Template alias>"
umask 077

for USE in sig enc; do
  KID=$APP-$USE-$SUFFIX
  vcert enroll -u $VENAFI_URL -t $TPP_TOKEN -z "$ZONE" \
    --csr local --key-type rsa --key-size 3072 --cn $KID \
    --key-file $KID-key.pem --cert-file $KID-cert.pem --chain-file $KID-chain.pem \
    --no-prompt --pickup-id-file $KID.pickup
done
```

- `--no-prompt` without `--key-password` writes an unencrypted key, which `mle-keytool` needs. If policy demands an encrypted key on disk, add `--key-password file:pw.txt` and decrypt just before step 4: `openssl pkey -in $KID-key.pem -passin file:pw.txt -out $KID-key.pem.plain && mv $KID-key.pem.plain $KID-key.pem`.
- For EC keys use `--key-type ecdsa --key-curve p256`.
- Add `--san-dns`, `-o`, `--ou` or `--field` only if your zone policy requires them.
- Keep the `.pickup` files: they hold the certificate IDs for `retire` and `revoke` later.

**Key usage comes from Venafi, not vcert.** vcert has no key usage flag. Ask your Venafi admin for a zone or CA template that issues **digitalSignature** for `*-sig-*` certs and **keyEncipherment** for `*-enc-*` certs (or two zones, one per use). With `--csr file:`, the CSR's key usage is honoured only if the CA template allows CSR extensions. Step 4 warns if the result is wrong.

**3. Or submit your own CSR** (from Option 1 or 2) when policy needs exact control:

```bash
for USE in sig enc; do
  KID=$APP-$USE-$SUFFIX
  vcert enroll -u $VENAFI_URL -t $TPP_TOKEN -z "$ZONE" \
    --csr file:$KID.csr --cert-file $KID-cert.pem --chain-file $KID-chain.pem \
    --pickup-id-file $KID.pickup
done
```

**4. Verify and write JWKS**

```bash
mle-keytool complete --app $APP --suffix $SUFFIX
```

This checks key match, validity and key usage (OpenSSL step 4 does the same by hand) and writes the JWKS files. vcert's `--format pkcs12` output is not read by the Vault provider, so JWKS is still the target.

**5. Continue with** Vault storage, partner exchange and cleanup below.

## Verification, Vault and partner exchange

These steps are the same whichever option made the keys.

### Verify

`mle-keytool complete` stops if a cert does not match its key or is outside its validity dates, and warns on wrong key usage or less than 30 days left. To check by hand, use OpenSSL step 4. Also confirm the CN of each cert equals its kid: partners' tools take the kid from the CN.

### Store your private keys in Vault

```bash
# first time for this app (creates the secret)
vault kv put secret/mle/$APP own-jwks=@$APP-own.jwks.json
# later changes (keeps the other fields)
vault kv patch secret/mle/$APP own-jwks=@$APP-own.jwks.json
```

`vault kv patch` fails if the secret does not exist yet, so use `put` once. Point the app at Vault with `mle.keys.vault.address`, `mle.keys.vault.secret-path` (here `mle/orders`) and either `token` or `role-id` plus `secret-id` (AppRole). Fields default to `own-jwks` and `peer-jwks`, and the app re-reads them every 5 minutes (`refresh-interval`), so new keys need no restart.

### Exchange public keys with partners

1. Send partners `$APP-public.jwks.json`, or the two `<kid>-cert.pem` files if they do not use JWKS. Neither contains anything secret.
2. Import each partner's two certs into one peer JWKS. The kid defaults to the cert CN; pass `--kid` if the partner uses a different kid in their headers.

```bash
mle-keytool import --use sig --cert partner-sig-cert.pem --public-jwks peer.jwks.json
mle-keytool import --use enc --cert partner-enc-cert.pem --public-jwks peer.jwks.json
vault kv patch secret/mle/$APP peer-jwks=@peer.jwks.json
```

If a partner sends bare public keys (`-----BEGIN PUBLIC KEY-----`, RSA 2048+ or EC P-256) instead of certs, import them with `--public-key`. There is no CN, so `--kid` is required: use the kid the partner puts in their JOSE headers.

```bash
mle-keytool import --use sig --public-key partner-sig.pem --kid partner-sig-2026q4 --public-jwks peer.jwks.json
mle-keytool import --use enc --public-key partner-enc.pem --kid partner-enc-2026q4 --public-jwks peer.jwks.json
```

These JWKs have no `x5c` and no expiry date, and no CA vouches for them. The tool warns and prints each key's SHA-256 JWK thumbprint (RFC 7638): confirm it with the partner over a second channel (a call or signed email, not the email that carried the key) before you store the file in Vault. Track the partner's rotation dates yourself.

If a partner sends a JWKS instead, merge its keys into `peer.jwks.json`. With several partners, all their keys go in the same `peer-jwks`, and `mle.keys.encryption-key-id` picks which partner key outbound messages are encrypted to.

### Clean up

```bash
shred -u $APP-*-key.pem $APP-own.jwks.json
```

Keep the CSRs, certs, chain and pickup files: they hold no secrets and help with renewal and revocation.

## Rotation

Rotate by issuing new keys under a new suffix, so the kid changes, and run old and new side by side until traffic has moved. Plan it well before the certs expire; `complete` starts warning 30 days out.

1. Run any option above with a new suffix, for example `SUFFIX=2027q1`. This gives `orders-sig-2027q1` and `orders-enc-2027q1`.
2. Send partners the new public keys. They add them to their `peer-jwks` next to your old ones.
3. Add your new private keys next to the old ones in Vault:

```bash
umask 077
vault kv get -field=own-jwks secret/mle/$APP > own.jwks.json
for USE in sig enc; do
  KID=$APP-$USE-2027q1
  mle-keytool import --use $USE --cert $KID-cert.pem --key $KID-key.pem \
    --own-jwks own.jwks.json --public-jwks public.jwks.json
done
vault kv patch secret/mle/$APP own-jwks=@own.jwks.json
```

4. Switch outbound: set `mle.keys.signing-key-id=orders-sig-2027q1`; partners set their `encryption-key-id` to `orders-enc-2027q1`. Inbound messages pick the key by the `kid` header, so both old and new keep working meanwhile.
5. Once the replay window (5 minutes by default) and any queue or topic backlog have drained, remove the old kids from `own-jwks`, ask partners to remove them from `peer-jwks`, and retire the old certs: `vcert retire -u $VENAFI_URL -t $TPP_TOKEN --id file:$OLD_KID.pickup`.

**Do not use `vcert renew` for rotation.** Renew keeps the old CN, so the new key would carry the old kid, and partners could no longer tell old and new apart.

## Which option to use

Use mle-keytool by default; reach for OpenSSL or vcert only when a policy or tooling constraint asks for it. All three keep private keys local and end in the same JWKS files.

|  | mle-keytool | OpenSSL | vcert `--csr local` |
| --- | --- | --- | --- |
| Best for | Most teams; pipelines with Java 17 | Exact control of the CSR; no Java on the key machine | Teams already scripting Venafi; fewest commands |
| Needs | Java 17, Gradle build | OpenSSL 1.1.1+ | vcert, Venafi API integration or API key |
| Key usage set by | The CSR (automatic) | The CSR (`-addext`) | Venafi zone or CA template only |
| Checks key match, dates, usage | Yes, in `complete` | By hand (step 4) | No; run `complete` after |
| Writes JWKS for Vault | Yes | No; needs `mle-keytool complete` | No; needs `mle-keytool complete` |
| EC (P-256) keys | `--ec` | `-newkey ec` | `--key-type ecdsa` |

Self-signed keys from `mle-keytool generate --self-signed` are for local development and tests only, never for shared environments.

## Sources

- `keytool/README.md` and the `keytool` module source in the project (checked 2026-12-13; `complete` and `import` tested against OpenSSL 3.0 keys and CSRs)
- `core` module source: `JosePayloadProtector`, `JwkSetKeyProvider`, `VaultKeyProvider` (kid handling, checked 2026-12-13)
- JMH benchmarks in [PR #1](https://github.com/rupeshraut/message-level-encryption/pull/1)
- [vcert CLI for Certificate Manager, Self-Hosted](https://github.com/Venafi/vcert/blob/master/README-CLI-PLATFORM.md)
- [vcert CLI for Certificate Manager, SaaS](https://github.com/Venafi/vcert/blob/master/README-CLI-CLOUD.md)

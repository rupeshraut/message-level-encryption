# mle-keytool

Creates the two key pairs each application needs (JWS signing, JWE encryption) and turns them into
the JWKS files the library reads from Vault. Every environment uses the **CSR route**: private keys
are generated where they will live and never pass through Venafi or the CA.

Build: `./gradlew :keytool:installDist` → `keytool/build/install/mle-keytool/bin/mle-keytool help`

Step-by-step guide covering all three ways to make the keys and certs (this tool, plain OpenSSL,
Venafi vcert), plus Vault storage, partner exchange and rotation: [docs/key-generation.md](../docs/key-generation.md).

## Key naming

`kid` = `<app>-sig-<suffix>` and `<app>-enc-<suffix>`, e.g. `orders-sig-2026q4`. The kid is the
certificate CN, the JWKS `kid`, and the PKCS12 alias. New suffix = new key (rotation).

| Key | Default | With `--ec` | CSR key usage |
|---|---|---|---|
| Signing | RSA 3072, PS256 | P-256, ES256 | digitalSignature |
| Encryption | RSA 3072, RSA-OAEP-256 | P-256, ECDH-ES+A256KW | keyEncipherment (EC: keyAgreement) |

## Per-environment flow (dev, test, prod)

Run on a trusted machine (or the deploy pipeline runner) for each app and environment.

```bash
APP=orders; SUFFIX=2026q4; ENV=prod
mkdir -p keys/$ENV && cd keys/$ENV

# 1. Keys + CSRs (private keys stay here, mode 600)
mle-keytool csr --app $APP --suffix $SUFFIX --subject "OU=Payments,O=Acme,C=US"

# 2. Venafi signs the CSRs (zone per environment)
for USE in sig enc; do
  KID=$APP-$USE-$SUFFIX
  vcert enroll -u $VENAFI_URL -t $VENAFI_TOKEN -z "Certificates\\MLE\\$ENV" \
    --csr file:$KID.csr --cert-file $KID-cert.pem --chain-file $KID-chain.pem
done

# 3. Pair certs with keys -> JWKS (checks key match, validity, key usage)
mle-keytool complete --app $APP --suffix $SUFFIX          # add --p12 --password ... if you also need PKCS12

# 4. Store in Vault (own keys) and send the public JWKS to partners
vault kv patch secret/mle/$APP own-jwks=@$APP-own.jwks.json
#    partners: mle-keytool import --use sig|enc --cert <partner-cert>.pem --public-jwks partner.jwks.json
vault kv patch secret/mle/$APP peer-jwks=@partner.jwks.json

# 5. Remove local private material
shred -u $APP-*-key.pem $APP-own.jwks.json
```

`complete` writes `<app>-own.jwks.json` (private, mode 600) and `<app>-public.jwks.json` (give to
partners). JWKs carry the certificate chain in `x5c`, so partners can check the issuer.

## Rotation

1. Run the flow with a new suffix (e.g. `2027q1`).
2. Publish the new public keys to partners first; they add them to their `peer-jwks` next to the old ones.
3. Add the new private keys to your `own-jwks` **next to** the old ones (import into the existing file:
   `mle-keytool import --use enc --cert new-cert.pem --key new-key.pem --own-jwks own.jwks.json --public-jwks public.jwks.json`).
4. Switch outbound to the new kids (`mle.keys.signing-key-id`, partners switch `encryption-key-id`).
5. After the replay window and any queue backlog have drained, remove the old keys.

## Other commands

- `import`: add one existing key (PEM cert + key, or PKCS12, e.g. Venafi-generated) or a partner's
  certificate to JWKS files. Replaces a key with the same kid.
- `generate --self-signed`: one-step self-signed keys for local development and unit tests only.

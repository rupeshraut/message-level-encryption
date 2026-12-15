package io.mle.core.key.hsm;

import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import io.mle.core.MleException;
import io.mle.core.MleException.Reason;
import io.mle.core.key.JwkSetKeyProvider;
import io.mle.core.key.KeyProvider;
import io.mle.core.key.PrivateKeyCrypto;
import java.security.Key;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * {@link KeyProvider} whose own private keys (signing and decryption) stay in a hardware security
 * module. The keys are reached through a JCA {@link KeyStore}: Java's built-in SunPKCS11 provider
 * for any PKCS#11 HSM (Thales Luna, Entrust nShield, Utimaco, AWS CloudHSM, YubiHSM, SoftHSM), or
 * the HSM vendor's own JCA provider. Signing and the decryption key step run inside the HSM; Nimbus
 * only ever holds a key handle. The JWS and JWE formats do not change, so partners see no difference.
 *
 * <p>Each private key in the HSM needs its certificate stored next to it (same CKA_ID), as after the
 * usual CSR flow. The key store alias (the PKCS#11 label) becomes the kid, for example
 * {@code app-sig-t1}. The key use comes from the certificate's key usage, or else from the alias
 * ({@code -sig-} or {@code -enc-}).
 *
 * <p>Partner public keys do not need an HSM: they come from a JWKS (file, Vault) or any other
 * {@link KeyProvider}, set with {@link Builder#peerKeys} or {@link Builder#peers}.
 *
 * <p>RSA-OAEP-256 (the default JWE algorithm) needs care: SunPKCS11 has no OAEP cipher. See
 * {@link OaepMode}.
 *
 * <pre>{@code
 * KeyProvider keys = HsmKeyProvider.builder()
 *         .pkcs11Config("/etc/mle/pkcs11.cfg")        // name=..., library=..., slot=...
 *         .pin(System.getenv("HSM_PIN").toCharArray())
 *         .signingKeyId("orders-sig-t1")
 *         .peerKeys(JWKSet.load(Path.of("/etc/mle/partners.jwks.json").toFile()))
 *         .build();
 * }</pre>
 */
public final class HsmKeyProvider implements KeyProvider {

    private static final Logger log = LoggerFactory.getLogger(HsmKeyProvider.class);

    /** How RSA-OAEP JWEs (RSA-OAEP-256 by default) are decrypted with an HSM key. */
    public enum OaepMode {
        /** Use the provider's OAEP cipher when it has one, otherwise {@link #RAW_RSA}. The default. */
        AUTO,
        /**
         * Only the provider's OAEP cipher (vendor JCA providers such as Luna or nShield). Fails at the
         * first decryption if the provider has none, which is always the case with SunPKCS11.
         */
        NATIVE,
        /**
         * The HSM does the raw RSA private-key operation (CKM_RSA_X_509) and the library removes the
         * OAEP padding. The key stays in the HSM, but the HSM policy must allow raw RSA decryption.
         */
        RAW_RSA
    }

    private final KeyStore keyStore;
    private final char[] pin;
    private final Provider provider;
    private final Set<String> keyIds;
    private final KeyProvider peers;
    private final String encryptionKeyId;
    private final JwkSetKeyProvider own;
    private final HsmCrypto crypto;
    private volatile JWKSet ownKeys;

    private HsmKeyProvider(Builder b) {
        this.pin = b.pin == null ? null : b.pin.clone();
        this.keyStore = b.keyStore != null ? b.keyStore : openKeyStore(b);
        this.provider = b.cryptoProvider != null ? b.cryptoProvider : keyStore.getProvider();
        this.keyIds = Set.copyOf(b.keyIds);
        this.peers = Objects.requireNonNull(b.peers, "peer keys (peerKeys or peers)");
        this.encryptionKeyId = b.encryptionKeyId;
        this.crypto = new HsmCrypto(provider, b.oaepMode);
        this.ownKeys = scan();
        this.own = JwkSetKeyProvider.builder()
                .ownKeys(() -> ownKeys)
                .peerKeys(new JWKSet())
                .signingKeyId(b.signingKeyId)
                .build();
    }

    public static Builder builder() {
        return new Builder();
    }

    @Override
    public JWK signingKey() {
        return own.signingKey();
    }

    @Override
    public JWK decryptionKey(JWEHeader header) {
        return own.decryptionKey(header);
    }

    @Override
    public JWK encryptionKey() {
        return encryptionKeyId != null ? peers.encryptionKey(encryptionKeyId) : peers.encryptionKey();
    }

    @Override
    public JWK encryptionKey(String kid) {
        return peers.encryptionKey(kid != null ? kid : encryptionKeyId);
    }

    @Override
    public JWK verificationKey(JWSHeader header) {
        return peers.verificationKey(header);
    }

    @Override
    public PrivateKeyCrypto privateKeyCrypto() {
        return crypto;
    }

    /** Public parts of the own keys found in the HSM, e.g. to publish them as a JWKS for partners. */
    public JWKSet ownPublicKeys() {
        return ownKeys.toPublicJWKSet();
    }

    /** The JCA provider that runs the private-key operations. */
    public Provider provider() {
        return provider;
    }

    /**
     * Reads the key entries from the HSM again, e.g. after a new key and certificate were added for a
     * rotation. Lookups keep using the previous keys until the new scan has finished.
     */
    public void refresh() {
        try {
            keyStore.load(null, pin);
        } catch (Exception e) {
            throw new MleException(Reason.KEY_NOT_FOUND, "Cannot reload the HSM key store: " + e.getMessage(), e);
        }
        ownKeys = scan();
    }

    private JWKSet scan() {
        List<JWK> keys = new ArrayList<>();
        try {
            for (String alias : Collections.list(keyStore.aliases())) {
                if (!keyStore.isKeyEntry(alias) || !keyIds.isEmpty() && !keyIds.contains(alias)) {
                    continue;
                }
                Key key = keyStore.getKey(alias, null);
                if (!(key instanceof PrivateKey privateKey)) {
                    continue;
                }
                Certificate cert = keyStore.getCertificate(alias);
                if (cert == null) {
                    log.warn("HSM key '{}' has no certificate next to it and is ignored", alias);
                    continue;
                }
                JWK jwk = toJwk(alias, privateKey, cert);
                if (jwk != null) {
                    keys.add(jwk);
                }
            }
        } catch (Exception e) {
            throw new MleException(Reason.KEY_NOT_FOUND, "Cannot read keys from the HSM: " + e.getMessage(), e);
        }
        if (!keyIds.isEmpty()) {
            Set<String> missing = new LinkedHashSet<>(keyIds);
            keys.forEach(k -> missing.remove(k.getKeyID()));
            if (!missing.isEmpty()) {
                throw new MleException(Reason.KEY_NOT_FOUND, "Keys " + missing + " were not found in the HSM (they need a certificate too)");
            }
        }
        log.info("Loaded {} key(s) from the HSM via {}: {}", keys.size(), provider.getName(),
                keys.stream().map(JWK::getKeyID).toList());
        return new JWKSet(keys);
    }

    private JWK toJwk(String alias, PrivateKey privateKey, Certificate cert) {
        PublicKey pub = cert.getPublicKey();
        KeyUse use = keyUse(alias, cert);
        if (pub instanceof RSAPublicKey rsa) {
            return new RSAKey.Builder(rsa).privateKey(privateKey).keyID(alias).keyUse(use).keyStore(keyStore).build();
        }
        if (pub instanceof ECPublicKey ec) {
            Curve curve = Curve.forECParameterSpec(ec.getParams());
            if (curve == null) {
                log.warn("HSM key '{}' uses an unsupported EC curve and is ignored", alias);
                return null;
            }
            return new ECKey.Builder(curve, ec).privateKey(privateKey).keyID(alias).keyUse(use).keyStore(keyStore).build();
        }
        log.warn("HSM key '{}' has unsupported type {} and is ignored", alias, pub.getAlgorithm());
        return null;
    }

    /** From the certificate's key usage when it names one purpose, else from the kid naming. */
    static KeyUse keyUse(String alias, Certificate cert) {
        if (cert instanceof X509Certificate x509 && x509.getKeyUsage() != null) {
            boolean[] ku = Arrays.copyOf(x509.getKeyUsage(), 9);
            boolean sig = ku[0] || ku[1];          // digitalSignature, nonRepudiation
            boolean enc = ku[2] || ku[3] || ku[4]; // keyEncipherment, dataEncipherment, keyAgreement
            if (sig != enc) {
                return sig ? KeyUse.SIGNATURE : KeyUse.ENCRYPTION;
            }
        }
        String a = alias.toLowerCase(java.util.Locale.ROOT);
        if (a.contains("-sig-") || a.endsWith("-sig")) {
            return KeyUse.SIGNATURE;
        }
        if (a.contains("-enc-") || a.endsWith("-enc")) {
            return KeyUse.ENCRYPTION;
        }
        return null;
    }

    private static KeyStore openKeyStore(Builder b) {
        Provider p = b.keyStoreProvider;
        if (p == null && b.pkcs11Config != null) {
            p = pkcs11Provider(b.pkcs11Config);
        }
        if (p == null) {
            throw new IllegalArgumentException("Set pkcs11Config, provider or keyStore");
        }
        try {
            KeyStore ks = KeyStore.getInstance(b.keyStoreType, p);
            ks.load(null, b.pin);
            return ks;
        } catch (Exception e) {
            throw new MleException(Reason.KEY_NOT_FOUND, "Cannot open the HSM key store (" + b.keyStoreType + " via "
                    + p.getName() + "): " + e.getMessage(), e);
        }
    }

    /**
     * Configures Java's SunPKCS11 provider. The provider is not installed globally.
     *
     * @param config path of a SunPKCS11 configuration file, or the configuration itself starting with {@code --}
     */
    public static Provider pkcs11Provider(String config) {
        Provider base = Security.getProvider("SunPKCS11");
        if (base == null) {
            throw new IllegalStateException("The SunPKCS11 provider is not available in this JDK");
        }
        try {
            return base.configure(config);
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("Invalid PKCS#11 configuration: " + e.getMessage(), e);
        }
    }

    public static final class Builder {
        private String pkcs11Config;
        private Provider keyStoreProvider;
        private Provider cryptoProvider;
        private String keyStoreType = "PKCS11";
        private KeyStore keyStore;
        private char[] pin;
        private final Set<String> keyIds = new LinkedHashSet<>();
        private KeyProvider peers;
        private String signingKeyId;
        private String encryptionKeyId;
        private OaepMode oaepMode = OaepMode.AUTO;

        private Builder() {
        }

        /**
         * SunPKCS11 configuration: a file path, or the configuration inline starting with {@code --},
         * for example {@code "--name=hsm\nlibrary=/opt/hsm/lib/libCryptoki2_64.so\nslot=0"}.
         */
        public Builder pkcs11Config(String config) {
            this.pkcs11Config = config;
            return this;
        }

        /**
         * An already configured JCA provider for the HSM, such as a vendor provider ({@code LunaProvider},
         * nCipher) or a SunPKCS11 instance. Use {@link #keyStoreType} for its key store type.
         */
        public Builder provider(Provider provider) {
            this.keyStoreProvider = provider;
            return this;
        }

        /** The installed JCA provider with this name, see {@link #provider(Provider)}. */
        public Builder provider(String name) {
            Provider p = Security.getProvider(name);
            if (p == null) {
                throw new IllegalArgumentException("No JCA provider named '" + name + "' is installed");
            }
            return provider(p);
        }

        /** Key store type of the provider. Default {@code PKCS11}; vendor providers often use their own (e.g. {@code Luna}). */
        public Builder keyStoreType(String type) {
            this.keyStoreType = type;
            return this;
        }

        /** An already loaded HSM key store. Overrides {@link #pkcs11Config} and {@link #provider}. */
        public Builder keyStore(KeyStore keyStore) {
            this.keyStore = keyStore;
            return this;
        }

        /** User PIN of the token (the key store password). The array is copied. */
        public Builder pin(char[] pin) {
            this.pin = pin == null ? null : pin.clone();
            return this;
        }

        /** Provider for the signing and decryption operations. Default: the key store's provider. */
        public Builder cryptoProvider(Provider provider) {
            this.cryptoProvider = provider;
            return this;
        }

        /** Only load these key aliases (kids); fail at start if one is missing. Default: all key entries. */
        public Builder keyIds(String... kids) {
            keyIds.addAll(List.of(kids));
            return this;
        }

        /** Only load these key aliases (kids); fail at start if one is missing. Default: all key entries. */
        public Builder keyIds(java.util.Collection<String> kids) {
            keyIds.addAll(kids);
            return this;
        }

        /** Partner public keys (verification and encryption). */
        public Builder peerKeys(JWKSet keys) {
            Objects.requireNonNull(keys, "keys");
            return peers(JwkSetKeyProvider.builder().ownKeys(new JWKSet()).peerKeys(keys).build());
        }

        /** Partner public keys, read on every call so they can be reloaded. */
        public Builder peerKeys(Supplier<JWKSet> keys) {
            Objects.requireNonNull(keys, "keys");
            return peers(JwkSetKeyProvider.builder().ownKeys(new JWKSet()).peerKeys(keys).build());
        }

        /**
         * Takes partner keys from another provider, such as a {@link io.mle.core.key.vault.VaultKeyProvider}.
         * Only its {@code encryptionKey} and {@code verificationKey} methods are used.
         */
        public Builder peers(KeyProvider peers) {
            this.peers = peers;
            return this;
        }

        /** kid (alias) of the own signing key. Optional when the HSM holds only one signing key. */
        public Builder signingKeyId(String kid) {
            this.signingKeyId = kid;
            return this;
        }

        /** kid of the default partner encryption key. Optional when there is only one. */
        public Builder encryptionKeyId(String kid) {
            this.encryptionKeyId = kid;
            return this;
        }

        /** How RSA-OAEP is decrypted. Default {@link OaepMode#AUTO}. */
        public Builder oaepMode(OaepMode mode) {
            this.oaepMode = Objects.requireNonNull(mode, "mode");
            return this;
        }

        /** Opens the key store and loads the key entries. Fails if the HSM cannot be reached. */
        public HsmKeyProvider build() {
            return new HsmKeyProvider(this);
        }
    }
}

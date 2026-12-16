package io.mle.core.key;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.text.ParseException;
import java.util.List;

/** Factory methods for common {@link KeyProvider} setups. */
public final class KeyProviders {

    private KeyProviders() {
    }

    /**
     * Builds a provider from two JWKS JSON documents ({@code {"keys":[...]}}).
     *
     * @param ownJwksJson  this application's private keys
     * @param peerJwksJson the peer's public keys
     */
    public static JwkSetKeyProvider fromJwks(String ownJwksJson, String peerJwksJson) {
        try {
            return JwkSetKeyProvider.builder()
                    .ownKeys(JWKSet.parse(ownJwksJson))
                    .peerKeys(JWKSet.parse(peerJwksJson))
                    .build();
        } catch (ParseException e) {
            throw new IllegalArgumentException("Invalid JWKS JSON: " + e.getMessage(), e);
        }
    }

    /** Same as {@link #fromJwks(String, String)} but reads the two JWKS documents from files. */
    public static JwkSetKeyProvider fromJwksFiles(Path ownJwks, Path peerJwks) {
        try {
            return fromJwks(Files.readString(ownJwks), Files.readString(peerJwks));
        } catch (IOException e) {
            throw new IllegalArgumentException("Cannot read JWKS file: " + e.getMessage(), e);
        }
    }

    /**
     * Builds a provider from Java KeyStores. Each entry's alias becomes its {@code kid}, so the
     * peer must use the same aliases as kids.
     *
     * @param ownKeyStore     key store holding this application's private keys (PKCS12 or JKS)
     * @param keyPassword     password of the private key entries
     * @param peerTrustStore  key store holding the peer's certificates
     * @param signingAlias    alias of the own signing key, or {@code null} if there is only one
     * @param encryptionAlias alias of the peer's encryption certificate, or {@code null} if only one
     */
    public static JwkSetKeyProvider fromKeyStore(KeyStore ownKeyStore, char[] keyPassword, KeyStore peerTrustStore,
                                                 String signingAlias, String encryptionAlias) {
        return fromKeyStore(ownKeyStore, keyPassword, peerTrustStore, signingAlias, encryptionAlias,
                PeerKeyPolicy.validityOnly());
    }

    /**
     * Like {@link #fromKeyStore(KeyStore, char[], KeyStore, String, String)}, with checks partner keys
     * must pass. The own key store may be a PKCS#11 (HSM) key store, loaded with {@link #loadPkcs11}: the
     * private keys then stay in the device.
     */
    public static JwkSetKeyProvider fromKeyStore(KeyStore ownKeyStore, char[] keyPassword, KeyStore peerTrustStore,
                                                 String signingAlias, String encryptionAlias, PeerKeyPolicy peerPolicy) {
        try {
            JWKSet own = JWKSet.load(ownKeyStore, name -> keyPassword);
            JWKSet peer = JWKSet.load(peerTrustStore, null).toPublicJWKSet();
            return JwkSetKeyProvider.builder()
                    .ownKeys(own)
                    .peerKeys(peer)
                    .signingKeyId(signingAlias)
                    .encryptionKeyId(encryptionAlias)
                    .peerKeyPolicy(peerPolicy)
                    .build();
        } catch (KeyStoreException e) {
            throw new IllegalArgumentException("Cannot load keys from key store: " + e.getMessage(), e);
        }
    }

    /**
     * Opens an HSM through PKCS#11 (the JDK's SunPKCS11 provider) as a key store, for
     * {@link #fromKeyStore(KeyStore, char[], KeyStore, String, String, PeerKeyPolicy)}. Private keys stay in
     * the device; signing and decryption run there. Each private key entry needs a certificate, and its
     * alias becomes the kid. Use RSA keys: the JOSE ECDH-ES decrypter needs the raw EC private key.
     *
     * @param config SunPKCS11 configuration: a file path, or the configuration text itself starting with
     *               {@code --} (e.g. {@code "--name=hsm\nlibrary=/usr/lib/libCryptoki2_64.so\nslot=0"})
     * @param pin    the token (user) PIN
     */
    public static KeyStore loadPkcs11(String config, char[] pin) {
        try {
            java.security.Provider base = java.security.Security.getProvider("SunPKCS11");
            if (base == null) {
                throw new IllegalStateException("The SunPKCS11 provider is not available in this JDK");
            }
            java.security.Provider provider = base.configure(config);
            // Registered so that JCA picks it for operations on its (non-exportable) keys.
            if (java.security.Security.getProvider(provider.getName()) == null) {
                java.security.Security.addProvider(provider);
            }
            KeyStore ks = KeyStore.getInstance("PKCS11", provider);
            ks.load(null, pin);
            return ks;
        } catch (Exception e) {
            throw new IllegalArgumentException("Cannot open the PKCS#11 key store: " + e.getMessage(), e);
        }
    }

    /** Loads a PKCS12 or JKS key store from a stream. */
    public static KeyStore loadKeyStore(InputStream in, String type, char[] storePassword) {
        try {
            KeyStore ks = KeyStore.getInstance(type);
            ks.load(in, storePassword);
            return ks;
        } catch (Exception e) {
            throw new IllegalArgumentException("Cannot load " + type + " key store: " + e.getMessage(), e);
        }
    }

    /**
     * Two parties that can talk to each other, with freshly generated RSA keys.
     * For tests and demos only: the keys live in memory and are lost on restart.
     */
    public static TestParties generateTestParties() {
        RSAKey aliceSig = rsa("alice-sig", KeyUse.SIGNATURE);
        RSAKey aliceEnc = rsa("alice-enc", KeyUse.ENCRYPTION);
        RSAKey bobSig = rsa("bob-sig", KeyUse.SIGNATURE);
        RSAKey bobEnc = rsa("bob-enc", KeyUse.ENCRYPTION);
        KeyProvider alice = JwkSetKeyProvider.builder()
                .ownKeys(new JWKSet(List.<JWK>of(aliceSig, aliceEnc)))
                .peerKeys(new JWKSet(List.<JWK>of(bobSig.toPublicJWK(), bobEnc.toPublicJWK())))
                .build();
        KeyProvider bob = JwkSetKeyProvider.builder()
                .ownKeys(new JWKSet(List.<JWK>of(bobSig, bobEnc)))
                .peerKeys(new JWKSet(List.<JWK>of(aliceSig.toPublicJWK(), aliceEnc.toPublicJWK())))
                .build();
        return new TestParties(alice, bob);
    }

    /**
     * One provider that sends to itself (signs and encrypts with keys it can also verify and
     * decrypt). For tests and demos only.
     */
    public static KeyProvider generateForTesting() {
        RSAKey sig = rsa("loopback-sig", KeyUse.SIGNATURE);
        RSAKey enc = rsa("loopback-enc", KeyUse.ENCRYPTION);
        JWKSet own = new JWKSet(List.<JWK>of(sig, enc));
        return JwkSetKeyProvider.builder().ownKeys(own).peerKeys(own).build();
    }

    /**
     * A hub application and several partners, for multi-partner tests. Every party gets a signing and
     * an encryption key named {@code <name>-sig-t1} and {@code <name>-enc-t1} (the mle-keytool naming).
     * The hub's peer set is the registry of all partners' public keys; each partner's peer set holds the
     * hub's public keys. Without a default {@code encryptionKeyId}, the hub must route to pick a
     * partner. For tests and demos only.
     *
     * @return providers by party name, the hub included
     */
    public static java.util.Map<String, KeyProvider> generateTestNetwork(String hub, String... partners) {
        java.util.Map<String, List<JWK>> own = new java.util.LinkedHashMap<>();
        for (String name : prepend(hub, partners)) {
            own.put(name, List.of(rsa(name + "-sig-t1", KeyUse.SIGNATURE), rsa(name + "-enc-t1", KeyUse.ENCRYPTION)));
        }
        java.util.Map<String, KeyProvider> out = new java.util.LinkedHashMap<>();
        java.util.List<JWK> registry = new java.util.ArrayList<>();
        for (String p : partners) {
            own.get(p).forEach(k -> registry.add(k.toPublicJWK()));
        }
        out.put(hub, JwkSetKeyProvider.builder().ownKeys(new JWKSet(own.get(hub))).peerKeys(new JWKSet(registry)).build());
        JWKSet hubPublic = new JWKSet(own.get(hub)).toPublicJWKSet();
        for (String p : partners) {
            out.put(p, JwkSetKeyProvider.builder().ownKeys(new JWKSet(own.get(p))).peerKeys(hubPublic).build());
        }
        return java.util.Collections.unmodifiableMap(out);
    }

    private static List<String> prepend(String first, String... rest) {
        java.util.List<String> all = new java.util.ArrayList<>();
        all.add(first);
        all.addAll(List.of(rest));
        return all;
    }

    /** Sender and receiver key providers produced by {@link #generateTestParties()}. */
    public record TestParties(KeyProvider alice, KeyProvider bob) {
    }

    private static RSAKey rsa(String kid, KeyUse use) {
        try {
            return new RSAKeyGenerator(2048).keyID(kid).keyUse(use).generate();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }
}

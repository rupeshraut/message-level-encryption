package io.mle.core;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWK;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Caches Nimbus signers, verifiers, encrypters and decrypters per key, so they are not rebuilt (key
 * conversion, JCA setup) on every message. These Nimbus classes are thread-safe.
 *
 * <p>An entry is reused only while the key provider returns the same key (same instance, or an equal
 * one) for that kid. After a key refresh that changes the key, the entry is rebuilt on first use.
 */
final class CryptoCache {

    private static final int LIMIT = 4_096;

    @FunctionalInterface
    interface Factory<T> {
        T create(JWK key) throws JOSEException;
    }

    private record Key(String purpose, String alg, String kid) {
    }

    private record Entry(JWK jwk, Object crypto) {
    }

    private final ConcurrentHashMap<Key, Entry> entries = new ConcurrentHashMap<>();

    @SuppressWarnings("unchecked")
    <T> T get(String purpose, String alg, JWK jwk, Factory<T> factory) throws JOSEException {
        Key key = new Key(purpose, alg, jwk.getKeyID());
        Entry e = entries.get(key);
        if (e != null && (e.jwk == jwk || e.jwk.equals(jwk))) {
            return (T) e.crypto;
        }
        T created = factory.create(jwk);
        if (entries.size() >= LIMIT) {
            entries.clear(); // kids are bounded in practice; this only guards against a misbehaving provider
        }
        entries.put(key, new Entry(jwk, created));
        return created;
    }

    int size() {
        return entries.size();
    }
}

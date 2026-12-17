package io.mle.core.key;

import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import io.mle.core.MleException;
import io.mle.core.MleException.Reason;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * {@link KeyProvider} backed by two JWK sets: this application's own private keys and the peer's
 * public keys. Keys are chosen by {@code kid}; when no kid is configured or sent, the single key
 * with a matching {@code use} (or no {@code use}) is taken, and more than one candidate is an error.
 *
 * <p>Several own keys can be held at once, so a receiver keeps decrypting with an old key while
 * senders move to a new one (rotation by kid). The sets are read through {@link Supplier}s, so a
 * caller can reload them (for example from a file or a JWKS URL) without rebuilding anything.
 *
 * <p>The peer set is the partner registry: it can hold the public keys of many partners, and
 * {@link #encryptionKey(String)} picks one by kid. Each set is indexed by kid once per instance the
 * supplier returns, and peer keys are reduced to their public part once, so lookups are a map get
 * and return the same {@link JWK} instance until the set is reloaded.
 */
public final class JwkSetKeyProvider implements KeyProvider {

    private static final org.slf4j.Logger LOG = org.slf4j.LoggerFactory.getLogger(JwkSetKeyProvider.class);

    private final Supplier<JWKSet> ownKeys;
    private final Supplier<JWKSet> peerKeys;
    private final String signingKeyId;
    private final String encryptionKeyId;
    private final PeerKeyPolicy peerPolicy;
    private volatile Index ownIndex;
    private volatile Index peerIndex;

    private JwkSetKeyProvider(Builder b) {
        this.ownKeys = Objects.requireNonNull(b.ownKeys, "ownKeys");
        this.peerKeys = Objects.requireNonNull(b.peerKeys, "peerKeys");
        this.signingKeyId = b.signingKeyId;
        this.encryptionKeyId = b.encryptionKeyId;
        this.peerPolicy = b.peerPolicy;
    }

    public static Builder builder() {
        return new Builder();
    }

    @Override
    public JWK signingKey() {
        JWK key = select(own(), signingKeyId, KeyUse.SIGNATURE, "own signing");
        requirePrivate(key, "signing");
        return key;
    }

    @Override
    public JWK encryptionKey() {
        return trusted(select(peer(), encryptionKeyId, KeyUse.ENCRYPTION, "peer encryption"));
    }

    @Override
    public JWK encryptionKey(String kid) {
        return trusted(select(peer(), kid != null ? kid : encryptionKeyId, KeyUse.ENCRYPTION, "peer encryption"));
    }

    @Override
    public JWK verificationKey(JWSHeader header) {
        return trusted(select(peer(), header.getKeyID(), KeyUse.SIGNATURE, "peer verification"));
    }

    private JWK trusted(JWK peerKey) {
        String why = peerPolicy.rejectNow(peerKey);
        if (why != null) {
            throw new MleException(Reason.KEY_NOT_FOUND, "Peer key '" + peerKey.getKeyID() + "' is not trusted: " + why);
        }
        return peerKey;
    }

    @Override
    public JWK decryptionKey(JWEHeader header) {
        JWK key = select(own(), header.getKeyID(), KeyUse.ENCRYPTION, "own decryption");
        requirePrivate(key, "decryption");
        return key;
    }

    private Index own() {
        JWKSet set = ownKeys.get();
        Index i = ownIndex;
        if (i == null || i.source != set) {
            i = new Index(set, false, null);
            ownIndex = i;
        }
        return i;
    }

    private Index peer() {
        JWKSet set = peerKeys.get();
        Index i = peerIndex;
        if (i == null || i.source != set) {
            i = new Index(set, true, peerPolicy);
            peerIndex = i;
        }
        return i;
    }

    /** A key set indexed by kid; the first key wins when kids repeat, as in {@link JWKSet#getKeyByKeyId}. */
    private static final class Index {
        final JWKSet source;
        final List<JWK> keys;
        final Map<String, JWK> byKid;
        final Map<String, String> rejected;

        Index(JWKSet source, boolean publicOnly, PeerKeyPolicy policy) {
            this.source = source;
            if (source == null) {
                this.keys = null;
                this.byKid = Map.of();
                this.rejected = Map.of();
                return;
            }
            Map<String, String> why = new HashMap<>();
            this.keys = source.getKeys().stream().map(k -> publicOnly ? publicPart(k) : k).filter(k -> {
                String reason = policy == null ? null : policy.rejectOnLoad(k);
                if (reason != null) {
                    why.put(String.valueOf(k.getKeyID()), reason);
                    LOG.warn("Peer key '{}' is not trusted and was dropped: {}", k.getKeyID(), reason);
                }
                return reason == null;
            }).toList();
            this.rejected = Map.copyOf(why);
            Map<String, JWK> map = new HashMap<>();
            for (JWK k : keys) {
                if (k.getKeyID() != null) {
                    map.putIfAbsent(k.getKeyID(), k);
                }
            }
            this.byKid = Map.copyOf(map);
        }
    }

    private static JWK select(Index set, String kid, KeyUse use, String what) {
        if (set.keys == null) {
            throw new MleException(Reason.KEY_NOT_FOUND, "No " + what + " key set configured");
        }
        if (kid != null) {
            JWK key = set.byKid.get(kid);
            if (key == null) {
                String rejected = set.rejected.get(kid);
                throw new MleException(Reason.KEY_NOT_FOUND, "No " + what + " key with kid '" + kid + "'"
                        + (rejected != null ? " (present but not trusted: " + rejected + ")" : ""));
            }
            if (key.getKeyUse() != null && !use.equals(key.getKeyUse())) {
                throw new MleException(Reason.KEY_NOT_FOUND,
                        "Key '" + kid + "' has use '" + key.getKeyUse().identifier() + "', expected '" + use.identifier() + "'");
            }
            return key;
        }
        List<JWK> candidates = set.keys.stream()
                .filter(k -> k.getKeyUse() == null || use.equals(k.getKeyUse()))
                .toList();
        if (candidates.size() != 1) {
            throw new MleException(Reason.KEY_NOT_FOUND, "Expected exactly one " + what + " key without a kid, found "
                    + candidates.size() + "; configure or send a kid");
        }
        return candidates.get(0);
    }

    /** Public part of an asymmetric key; shared secret (oct) keys are returned as they are. */
    static JWK publicPart(JWK key) {
        return key instanceof OctetSequenceKey || !key.isPrivate() ? key : key.toPublicJWK();
    }

    static JWKSet publicPart(JWKSet set) {
        return new JWKSet(set.getKeys().stream().map(JwkSetKeyProvider::publicPart).toList());
    }

    private static void requirePrivate(JWK key, String what) {
        if (!key.isPrivate()) {
            throw new MleException(Reason.KEY_NOT_FOUND, "The " + what + " key '" + key.getKeyID() + "' has no private part");
        }
    }

    public static final class Builder {
        private Supplier<JWKSet> ownKeys;
        private Supplier<JWKSet> peerKeys;
        private String signingKeyId;
        private String encryptionKeyId;
        private PeerKeyPolicy peerPolicy = PeerKeyPolicy.validityOnly();

        private Builder() {
        }

        /**
         * Checks partner keys must pass before they are used: pinned thumbprints, an x5c chain to trust
         * anchors, validity dates. Defaults to validity dates only.
         */
        public Builder peerKeyPolicy(PeerKeyPolicy policy) {
            this.peerPolicy = Objects.requireNonNull(policy, "policy");
            return this;
        }

        /** This application's private keys (signing and decryption). */
        public Builder ownKeys(JWKSet keys) {
            Objects.requireNonNull(keys, "keys");
            this.ownKeys = () -> keys;
            return this;
        }

        /** This application's private keys, read on every call so they can be reloaded. */
        public Builder ownKeys(Supplier<JWKSet> keys) {
            this.ownKeys = keys;
            return this;
        }

        /** The peer's public keys (verification and encryption). Private parts are dropped; shared secret keys are kept. */
        public Builder peerKeys(JWKSet keys) {
            Objects.requireNonNull(keys, "keys");
            JWKSet publicOnly = publicPart(keys);
            this.peerKeys = () -> publicOnly;
            return this;
        }

        /** The peer's public keys, read on every call so they can be reloaded. */
        public Builder peerKeys(Supplier<JWKSet> keys) {
            this.peerKeys = keys;
            return this;
        }

        /** kid of the own key used for signing. Optional when only one own signing key exists. */
        public Builder signingKeyId(String kid) {
            this.signingKeyId = kid;
            return this;
        }

        /**
         * kid of the default peer key used for encryption. Optional when only one peer encryption key
         * exists. Routes ({@link io.mle.core.route.Route#encryptTo}) override it per destination.
         */
        public Builder encryptionKeyId(String kid) {
            this.encryptionKeyId = kid;
            return this;
        }

        public JwkSetKeyProvider build() {
            return new JwkSetKeyProvider(this);
        }
    }
}

package io.mle.core.key;

import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import io.mle.core.MleException;
import io.mle.core.MleException.Reason;
import java.util.List;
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
 */
public final class JwkSetKeyProvider implements KeyProvider {

    private final Supplier<JWKSet> ownKeys;
    private final Supplier<JWKSet> peerKeys;
    private final String signingKeyId;
    private final String encryptionKeyId;

    private JwkSetKeyProvider(Builder b) {
        this.ownKeys = Objects.requireNonNull(b.ownKeys, "ownKeys");
        this.peerKeys = Objects.requireNonNull(b.peerKeys, "peerKeys");
        this.signingKeyId = b.signingKeyId;
        this.encryptionKeyId = b.encryptionKeyId;
    }

    public static Builder builder() {
        return new Builder();
    }

    @Override
    public JWK signingKey() {
        JWK key = select(ownKeys.get(), signingKeyId, KeyUse.SIGNATURE, "own signing");
        requirePrivate(key, "signing");
        return key;
    }

    @Override
    public JWK encryptionKey() {
        return publicPart(select(peerKeys.get(), encryptionKeyId, KeyUse.ENCRYPTION, "peer encryption"));
    }

    @Override
    public JWK verificationKey(JWSHeader header) {
        return publicPart(select(peerKeys.get(), header.getKeyID(), KeyUse.SIGNATURE, "peer verification"));
    }

    @Override
    public JWK decryptionKey(JWEHeader header) {
        JWK key = select(ownKeys.get(), header.getKeyID(), KeyUse.ENCRYPTION, "own decryption");
        requirePrivate(key, "decryption");
        return key;
    }

    private static JWK select(JWKSet set, String kid, KeyUse use, String what) {
        if (set == null) {
            throw new MleException(Reason.KEY_NOT_FOUND, "No " + what + " key set configured");
        }
        if (kid != null) {
            JWK key = set.getKeyByKeyId(kid);
            if (key == null) {
                throw new MleException(Reason.KEY_NOT_FOUND, "No " + what + " key with kid '" + kid + "'");
            }
            if (key.getKeyUse() != null && !use.equals(key.getKeyUse())) {
                throw new MleException(Reason.KEY_NOT_FOUND,
                        "Key '" + kid + "' has use '" + key.getKeyUse().identifier() + "', expected '" + use.identifier() + "'");
            }
            return key;
        }
        List<JWK> candidates = set.getKeys().stream()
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
        return key instanceof OctetSequenceKey ? key : key.toPublicJWK();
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

        private Builder() {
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

        /** kid of the peer key used for encryption. Optional when only one peer encryption key exists. */
        public Builder encryptionKeyId(String kid) {
            this.encryptionKeyId = kid;
            return this;
        }

        public JwkSetKeyProvider build() {
            return new JwkSetKeyProvider(this);
        }
    }
}

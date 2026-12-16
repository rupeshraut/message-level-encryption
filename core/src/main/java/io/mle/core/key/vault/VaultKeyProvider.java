package io.mle.core.key.vault;

import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import io.mle.core.MleException;
import io.mle.core.MleException.Reason;
import io.mle.core.key.JwkSetKeyProvider;
import io.mle.core.key.KeyProvider;
import java.net.URI;
import java.net.http.HttpClient;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * {@link KeyProvider} that reads JWK sets from HashiCorp Vault's key/value secrets engine.
 *
 * <p>Expected secret layout (default field names, configurable): one secret with a field
 * {@code own-jwks} holding this application's private JWKS and a field {@code peer-jwks} holding
 * the peer's public JWKS. With several partners, {@code peer-jwks} is the partner registry: it holds
 * every partner's public keys, each with its own kid, and routes pick one per destination.
 * Each field may be a JSON string or a JSON object. The peer keys may
 * live in a separate secret ({@link Builder#peerSecretPath}).
 *
 * <p>Secrets are cached and re-read after {@link Builder#refreshInterval} (default 5 minutes), so
 * rotated keys are picked up without a restart. If a refresh fails, the last good keys keep being
 * used and a warning is logged. No Vault client library is needed; it uses the JDK HttpClient.
 */
public final class VaultKeyProvider implements KeyProvider {

    private static final Logger log = LoggerFactory.getLogger(VaultKeyProvider.class);

    private final VaultClient client;
    private final String mount;
    private final int kvVersion;
    private final CachedSet own;
    private final CachedSet peer;
    private final JwkSetKeyProvider delegate;

    private VaultKeyProvider(Builder b) {
        Objects.requireNonNull(b.address, "address");
        Objects.requireNonNull(b.auth, "auth");
        Objects.requireNonNull(b.secretPath, "secretPath");
        if (!"https".equalsIgnoreCase(b.address.getScheme()) && !b.allowInsecure) {
            throw new IllegalArgumentException("Vault address must use https (the token would travel in clear): "
                    + b.address + ". Call allowInsecure(true) only for local development.");
        }
        HttpClient http = b.httpClient != null ? b.httpClient
                : HttpClient.newBuilder().connectTimeout(b.timeout).build();
        this.client = new VaultClient(http, b.address, b.namespace, b.auth, b.timeout, b.clock);
        this.mount = b.mount;
        this.kvVersion = b.kvVersion;
        this.own = new CachedSet(b.secretPath, b.ownKeysField, b.refreshInterval, b.maxStaleness, b.clock, false);
        this.peer = new CachedSet(b.peerSecretPath != null ? b.peerSecretPath : b.secretPath, b.peerKeysField,
                b.refreshInterval, b.maxStaleness, b.clock, true);
        this.delegate = JwkSetKeyProvider.builder()
                .ownKeys(own::get)
                .peerKeys(peer::get)
                .signingKeyId(b.signingKeyId)
                .encryptionKeyId(b.encryptionKeyId)
                .peerKeyPolicy(b.peerKeyPolicy)
                .build();
    }

    public static Builder builder() {
        return new Builder();
    }

    @Override
    public JWK signingKey() {
        return delegate.signingKey();
    }

    @Override
    public JWK encryptionKey() {
        return delegate.encryptionKey();
    }

    @Override
    public JWK encryptionKey(String kid) {
        return delegate.encryptionKey(kid);
    }

    @Override
    public JWK verificationKey(JWSHeader header) {
        return delegate.verificationKey(header);
    }

    @Override
    public JWK decryptionKey(JWEHeader header) {
        return delegate.decryptionKey(header);
    }

    /** Forces the next key lookup to read Vault again, e.g. after a rotation event. */
    public void invalidate() {
        own.invalidate();
        peer.invalidate();
    }

    private final class CachedSet {
        private final String path;
        private final String field;
        private final Duration ttl;
        private final Duration maxStaleness;
        private final Clock clock;
        private volatile Instant loadedAt = Instant.MIN;
        private final boolean publicOnly;
        private volatile JWKSet value;
        private volatile Instant expires = Instant.MIN;
        private final java.util.concurrent.locks.ReentrantLock refreshing = new java.util.concurrent.locks.ReentrantLock();

        CachedSet(String path, String field, Duration ttl, Duration maxStaleness, Clock clock, boolean publicOnly) {
            this.path = path;
            this.field = field;
            this.ttl = ttl;
            this.maxStaleness = maxStaleness;
            this.clock = clock;
            this.publicOnly = publicOnly;
        }

        /**
         * Lock-free while the keys are fresh. When they expire, one thread reloads from Vault and the
         * others keep using the previous keys meanwhile; only the very first load makes callers wait.
         */
        JWKSet get() {
            JWKSet current = value;
            if (current != null && clock.instant().isBefore(expires)) {
                return current;
            }
            if (current != null) {
                if (!refreshing.tryLock()) {
                    return checkStaleness(current);
                }
            } else {
                refreshing.lock();
            }
            try {
                if (value != null && clock.instant().isBefore(expires)) {
                    return value;
                }
                try {
                    value = load();
                    loadedAt = clock.instant();
                    expires = loadedAt.plus(ttl);
                } catch (MleException e) {
                    if (value == null) {
                        throw e;
                    }
                    log.warn("Refreshing keys from Vault {}/{} failed, keeping previous keys: {}", mount, path, e.getMessage());
                    expires = clock.instant().plus(ttl.dividedBy(10));
                }
                return checkStaleness(value);
            } finally {
                refreshing.unlock();
            }
        }

        void invalidate() {
            expires = Instant.MIN;
        }

        /**
         * Fails closed once the keys are older than maxStaleness: a partner key removed from Vault after a
         * compromise must not stay trusted just because Vault cannot be reached.
         */
        private JWKSet checkStaleness(JWKSet set) {
            if (maxStaleness != null && clock.instant().isAfter(loadedAt.plus(maxStaleness))) {
                throw new MleException(Reason.KEY_NOT_FOUND, "Keys from Vault " + mount + "/" + path
                        + " were last refreshed at " + loadedAt + ", more than " + maxStaleness + " ago");
            }
            return set;
        }

        private JWKSet load() {
            Map<String, Object> data = client.readSecret(mount, path, kvVersion);
            Object raw = data.get(field);
            if (raw == null) {
                throw new MleException(Reason.KEY_NOT_FOUND, "Vault secret " + mount + "/" + path + " has no field '" + field + "'");
            }
            try {
                @SuppressWarnings("unchecked")
                JWKSet set = raw instanceof Map<?, ?> m ? JWKSet.parse((Map<String, Object>) m) : JWKSet.parse(raw.toString());
                return publicOnly ? new JWKSet(set.getKeys().stream()
                        .map(k -> k instanceof com.nimbusds.jose.jwk.OctetSequenceKey ? k : k.toPublicJWK()).toList()) : set;
            } catch (ParseException e) {
                throw new MleException(Reason.KEY_NOT_FOUND,
                        "Field '" + field + "' of Vault secret " + mount + "/" + path + " is not a JWKS", e);
            }
        }
    }

    public static final class Builder {
        private URI address;
        private VaultAuth auth;
        private String namespace;
        private String mount = "secret";
        private int kvVersion = 2;
        private String secretPath;
        private String peerSecretPath;
        private String ownKeysField = "own-jwks";
        private String peerKeysField = "peer-jwks";
        private String signingKeyId;
        private String encryptionKeyId;
        private Duration refreshInterval = Duration.ofMinutes(5);
        private Duration maxStaleness = Duration.ofHours(24);
        private boolean allowInsecure;
        private io.mle.core.key.PeerKeyPolicy peerKeyPolicy = io.mle.core.key.PeerKeyPolicy.validityOnly();

        /** Checks partner keys from Vault must pass: pins kept outside Vault, x5c chain, validity. */
        public Builder peerKeyPolicy(io.mle.core.key.PeerKeyPolicy policy) {
            this.peerKeyPolicy = Objects.requireNonNull(policy, "policy");
            return this;
        }
        private Duration timeout = Duration.ofSeconds(10);
        private HttpClient httpClient;
        private Clock clock = Clock.systemUTC();

        private Builder() {
        }

        /** Vault address, e.g. {@code https://vault.example.com:8200}. */
        public Builder address(URI address) {
            this.address = address;
            return this;
        }

        public Builder address(String address) {
            return address(URI.create(address));
        }

        public Builder auth(VaultAuth auth) {
            this.auth = auth;
            return this;
        }

        /** Vault Enterprise namespace, sent as X-Vault-Namespace. */
        public Builder namespace(String namespace) {
            this.namespace = namespace;
            return this;
        }

        /** KV engine mount. Defaults to {@code secret}. */
        public Builder mount(String mount) {
            this.mount = Objects.requireNonNull(mount);
            return this;
        }

        /** KV engine version, 1 or 2. Defaults to 2. */
        public Builder kvVersion(int kvVersion) {
            if (kvVersion != 1 && kvVersion != 2) {
                throw new IllegalArgumentException("kvVersion must be 1 or 2");
            }
            this.kvVersion = kvVersion;
            return this;
        }

        /** Path of the secret inside the mount, e.g. {@code mle/payments-service}. */
        public Builder secretPath(String secretPath) {
            this.secretPath = secretPath;
            return this;
        }

        /** Path of a separate secret holding the peer's public keys. Defaults to {@link #secretPath}. */
        public Builder peerSecretPath(String peerSecretPath) {
            this.peerSecretPath = peerSecretPath;
            return this;
        }

        public Builder ownKeysField(String field) {
            this.ownKeysField = Objects.requireNonNull(field);
            return this;
        }

        public Builder peerKeysField(String field) {
            this.peerKeysField = Objects.requireNonNull(field);
            return this;
        }

        public Builder signingKeyId(String kid) {
            this.signingKeyId = kid;
            return this;
        }

        public Builder encryptionKeyId(String kid) {
            this.encryptionKeyId = kid;
            return this;
        }

        public Builder refreshInterval(Duration refreshInterval) {
            this.refreshInterval = Objects.requireNonNull(refreshInterval);
            return this;
        }

        /**
         * How long the last keys keep being used while Vault cannot be reached. Past that, lookups fail
         * with KEY_NOT_FOUND. Defaults to 24 hours; {@code null} keeps old keys forever (not recommended).
         */
        public Builder maxStaleness(Duration maxStaleness) {
            this.maxStaleness = maxStaleness;
            return this;
        }

        /** Allows an {@code http://} Vault address. For local development only: the token is sent in clear. */
        public Builder allowInsecure(boolean allowInsecure) {
            this.allowInsecure = allowInsecure;
            return this;
        }

        public Builder timeout(Duration timeout) {
            this.timeout = Objects.requireNonNull(timeout);
            return this;
        }

        /** Custom HttpClient, e.g. with an SSLContext that trusts a private CA. */
        public Builder httpClient(HttpClient httpClient) {
            this.httpClient = httpClient;
            return this;
        }

        Builder clock(Clock clock) {
            this.clock = clock;
            return this;
        }

        public VaultKeyProvider build() {
            return new VaultKeyProvider(this);
        }
    }
}

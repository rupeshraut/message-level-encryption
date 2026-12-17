package io.mle.spring;

import io.mle.core.InboundPolicy;
import io.mle.core.ProtectionMode;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.core.io.Resource;

/**
 * {@code mle.*} properties. Example:
 *
 * <pre>
 * mle:
 *   enabled: true
 *   mode: sign-then-encrypt
 *   inbound-policy: required
 *   keys:
 *     own-jwks: file:/etc/mle/own.jwks.json
 *     peer-jwks: classpath:partner.jwks.json
 *   routes:                       # several partners: one route per destination
 *     - match: { kafka-topic: "payments.request" }
 *       encrypt-to: payments-enc-2026q4
 *     - match: { kafka-topic: "payments.response" }
 *       accept-from: [ "payments-sig-*" ]
 * </pre>
 */
@ConfigurationProperties(prefix = "mle")
public class MleProperties {

    /**
     * Global on/off switch for outbound protection. When false, payloads are sent in clear; inbound
     * payloads are still verified, and clear ones accepted only with inbound-policy=optional.
     */
    private boolean enabled = true;

    /** What outbound payloads become, and what inbound payloads must be. */
    private ProtectionMode mode = ProtectionMode.SIGN_THEN_ENCRYPT;

    /** Whether inbound payloads that are not JOSE are rejected (required) or passed through (optional). */
    private InboundPolicy inboundPolicy = InboundPolicy.REQUIRED;

    /** Outbound JWS algorithm, e.g. PS256. Derived from the signing key when unset. */
    private String jwsAlgorithm;

    /** Outbound JWE key management algorithm, e.g. RSA-OAEP-256. Derived from the encryption key when unset. */
    private String jweAlgorithm;

    /** Outbound JWE content encryption method. */
    private String encryptionMethod = "A256GCM";

    private final Keys keys = new Keys();

    private final Replay replay = new Replay();

    private final AllowedAlgorithms allowedAlgorithms = new AllowedAlgorithms();

    /**
     * Reject inbound messages that do not name their recipient key (rjkt), their Kafka topic / JMS
     * destination (dst), or, for REST responses, the request they answer (irt). Mismatches are always
     * rejected. Turn off only while partners on older versions still send.
     */
    private boolean requireBinding = true;

    /** Bind Kafka topics and JMS destinations (dst). Turn off when names differ between sender and receiver. */
    private boolean bindDestination = true;

    /**
     * Deny by default: reject messages on destinations without a route, or on routes without accept-from.
     * Unset means on as soon as any route has accept-from, off otherwise.
     */
    private Boolean strictRoutes;

    public Boolean getStrictRoutes() { return strictRoutes; }
    public void setStrictRoutes(Boolean strictRoutes) { this.strictRoutes = strictRoutes; }

    public boolean isRequireBinding() { return requireBinding; }
    public void setRequireBinding(boolean requireBinding) { this.requireBinding = requireBinding; }
    public boolean isBindDestination() { return bindDestination; }
    public void setBindDestination(boolean bindDestination) { this.bindDestination = bindDestination; }

    /** Algorithms accepted inbound. Empty lists keep the defaults (asymmetric algorithms, AES-GCM only). */
    public AllowedAlgorithms getAllowedAlgorithms() { return allowedAlgorithms; }

    public static class AllowedAlgorithms {
        /** JWS algorithms, e.g. PS256, ES256. Default: PS*, RS*, ES*. Add HS256 only for shared-key partners. */
        private java.util.List<String> jws = new java.util.ArrayList<>();
        /** JWE key management algorithms. Default: RSA-OAEP-256/384/512, ECDH-ES(+A128/192/256KW). */
        private java.util.List<String> jwe = new java.util.ArrayList<>();
        /** JWE content encryption methods. Default: A128GCM, A192GCM, A256GCM. */
        private java.util.List<String> enc = new java.util.ArrayList<>();

        public java.util.List<String> getJws() { return jws; }
        public void setJws(java.util.List<String> jws) { this.jws = jws; }
        public java.util.List<String> getJwe() { return jwe; }
        public void setJwe(java.util.List<String> jwe) { this.jwe = jwe; }
        public java.util.List<String> getEnc() { return enc; }
        public void setEnc(java.util.List<String> enc) { this.enc = enc; }
    }

    /**
     * Per-destination routes, first match wins: which partner key outbound payloads are encrypted to,
     * which partner signing keys are accepted inbound, and per-destination switches. Destinations
     * without a route use keys.encryption-key-id and accept any partner in the registry.
     */
    private java.util.List<RouteSpec> routes = new java.util.ArrayList<>();

    private final Reply reply = new Reply();

    public java.util.List<RouteSpec> getRoutes() { return routes; }
    public void setRoutes(java.util.List<RouteSpec> routes) { this.routes = routes; }

    /** How a reply (REST response) finds the requester's encryption key. */
    public Reply getReply() { return reply; }

    public static class RouteSpec {

        /** Which destination this route is for. Set exactly one field. */
        private final Match match = new Match();

        /** kid of the partner's public encryption key (in peer-jwks) to encrypt outbound payloads to. */
        private String encryptTo;

        /** Signing kid patterns accepted inbound, e.g. payments-sig-*. Empty accepts any registered partner. */
        private java.util.List<String> acceptFrom = new java.util.ArrayList<>();

        /** Per-route switch on top of mle.enabled. Off sends in clear and accepts clear payloads. */
        private boolean enabled = true;

        /** Overrides mle.inbound-policy for this route. */
        private InboundPolicy inboundPolicy;

        /**
         * Overrides mle.replay.max-age for this route. Kafka and MQ messages can legitimately be read
         * late (lag, offset resets, DLT reprocessing): use the topic retention, or 0 to turn the age check off.
         */
        private java.time.Duration maxMessageAge;

        /** Overrides mle.replay.detect-duplicates for this route (shared store via mle.replay.store). */
        private Boolean detectDuplicates;

        /**
         * When ids are recorded on this route: on-receive, or after-processing (Kafka listener success,
         * JMS commit), so a redelivery after a consumer crash is accepted. Overrides mle.replay.duplicate-marking.
         */
        private io.mle.core.DuplicateMarking duplicateMarking;

        /**
         * Overrides mle.bind-destination for messages received here. Set false for queues and topics that
         * receive messages sent elsewhere (MQ backout queues, custom dead-letter names).
         */
        private Boolean bindDestination;

        public Boolean getBindDestination() { return bindDestination; }
        public void setBindDestination(Boolean bindDestination) { this.bindDestination = bindDestination; }

        public io.mle.core.DuplicateMarking getDuplicateMarking() { return duplicateMarking; }
        public void setDuplicateMarking(io.mle.core.DuplicateMarking duplicateMarking) { this.duplicateMarking = duplicateMarking; }

        public java.time.Duration getMaxMessageAge() { return maxMessageAge; }
        public void setMaxMessageAge(java.time.Duration maxMessageAge) { this.maxMessageAge = maxMessageAge; }
        public Boolean getDetectDuplicates() { return detectDuplicates; }
        public void setDetectDuplicates(Boolean detectDuplicates) { this.detectDuplicates = detectDuplicates; }

        public Match getMatch() { return match; }
        public String getEncryptTo() { return encryptTo; }
        public void setEncryptTo(String encryptTo) { this.encryptTo = encryptTo; }
        public java.util.List<String> getAcceptFrom() { return acceptFrom; }
        public void setAcceptFrom(java.util.List<String> acceptFrom) { this.acceptFrom = acceptFrom; }
        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public InboundPolicy getInboundPolicy() { return inboundPolicy; }
        public void setInboundPolicy(InboundPolicy inboundPolicy) { this.inboundPolicy = inboundPolicy; }
    }

    /** Destination patterns: ** matches anything, * anything except /. */
    public static class Match {
        /** Kafka topic, e.g. payments.request or ledger.*. */
        private String kafkaTopic;
        /** JMS queue (IBM MQ, Solace), e.g. SETTLE.REQ. */
        private String jmsQueue;
        /** JMS topic. */
        private String jmsTopic;
        /** URL an HTTP client calls, e.g. https://cards.partner.com/**. */
        private String url;
        /** Request path the HTTP server receives, e.g. /payments/**. */
        private String path;

        public String getKafkaTopic() { return kafkaTopic; }
        public void setKafkaTopic(String kafkaTopic) { this.kafkaTopic = kafkaTopic; }
        public String getJmsQueue() { return jmsQueue; }
        public void setJmsQueue(String jmsQueue) { this.jmsQueue = jmsQueue; }
        public String getJmsTopic() { return jmsTopic; }
        public void setJmsTopic(String jmsTopic) { this.jmsTopic = jmsTopic; }
        public String getUrl() { return url; }
        public void setUrl(String url) { this.url = url; }
        public String getPath() { return path; }
        public void setPath(String path) { this.path = path; }
    }

    public static class Reply {

        /** Derive the reply key from the request's signer kid by replacing -sig- with -enc-, when that key exists. */
        private boolean deriveFromSignerKid = true;

        /** Explicit reply keys, checked first: signer kid pattern to partner encryption kid. */
        private java.util.List<ReplyKey> keys = new java.util.ArrayList<>();

        public boolean isDeriveFromSignerKid() { return deriveFromSignerKid; }
        public void setDeriveFromSignerKid(boolean deriveFromSignerKid) { this.deriveFromSignerKid = deriveFromSignerKid; }
        public java.util.List<ReplyKey> getKeys() { return keys; }
        public void setKeys(java.util.List<ReplyKey> keys) { this.keys = keys; }
    }

    public static class ReplyKey {
        /** Signer kid pattern, e.g. payments-sig-*. */
        private String signer;
        /** Partner encryption kid to encrypt replies to. */
        private String encryptTo;

        public String getSigner() { return signer; }
        public void setSigner(String signer) { this.signer = signer; }
        public String getEncryptTo() { return encryptTo; }
        public void setEncryptTo(String encryptTo) { this.encryptTo = encryptTo; }
    }

    /** Replay protection: message age window and duplicate detection. */
    public Replay getReplay() {
        return replay;
    }

    public static class Replay {

        /** Reject inbound messages older than this (by their signed iat). 0 turns the check off. */
        private java.time.Duration maxAge = java.time.Duration.ofMinutes(5);

        /** Allowed clock difference between sender and receiver. */
        private java.time.Duration clockSkew = java.time.Duration.ofSeconds(60);

        /**
         * Reject a message id (jti) seen before. Uses the app's ReplayCache bean, or an in-memory
         * cache for a single instance; use store=jdbc or redis when several instances share traffic.
         * On by default. Ids are recorded after processing (see duplicate-marking), so a broker
         * redelivery after a crash is still accepted.
         */
        private boolean detectDuplicates = true;

        /**
         * How long message ids are kept where no age window applies (a route with max-message-age 0).
         * Should cover how late a message can legitimately arrive, e.g. the topic retention.
         */
        private java.time.Duration duplicateRetention = java.time.Duration.ofDays(7);

        /**
         * Where message ids are kept: in-memory (one instance only), jdbc (the app's DataSource) or
         * redis (the app's StringRedisTemplate). A ReplayCache bean of the app wins over all three.
         */
        private Store store = Store.IN_MEMORY;

        /**
         * When message ids are recorded where a route does not say: on-receive, after-processing, or auto
         * (after-processing on Kafka and JMS, on-receive for REST and direct calls).
         */
        private io.mle.core.DuplicateMarking duplicateMarking = io.mle.core.DuplicateMarking.AUTO;

        public io.mle.core.DuplicateMarking getDuplicateMarking() { return duplicateMarking; }
        public void setDuplicateMarking(io.mle.core.DuplicateMarking duplicateMarking) { this.duplicateMarking = duplicateMarking; }

        private final Jdbc jdbc = new Jdbc();

        private final Redis redis = new Redis();

        public java.time.Duration getDuplicateRetention() { return duplicateRetention; }
        public void setDuplicateRetention(java.time.Duration duplicateRetention) { this.duplicateRetention = duplicateRetention; }
        public Store getStore() { return store; }
        public void setStore(Store store) { this.store = store; }
        public Jdbc getJdbc() { return jdbc; }
        public Redis getRedis() { return redis; }

        public enum Store { IN_MEMORY, JDBC, REDIS }

        public static class Jdbc {
            /** Table with columns jti VARCHAR(128) PRIMARY KEY, expires_at BIGINT. */
            private String table = "mle_replay";
            /** Create the table at startup if it is missing. Prefer your migration tool in production. */
            private boolean initializeSchema = false;

            public String getTable() { return table; }
            public void setTable(String table) { this.table = table; }
            public boolean isInitializeSchema() { return initializeSchema; }
            public void setInitializeSchema(boolean initializeSchema) { this.initializeSchema = initializeSchema; }
        }

        public static class Redis {
            /** Prefix of the keys holding message ids. */
            private String keyPrefix = "mle:jti:";

            public String getKeyPrefix() { return keyPrefix; }
            public void setKeyPrefix(String keyPrefix) { this.keyPrefix = keyPrefix; }
        }

        public java.time.Duration getMaxAge() { return maxAge; }
        public void setMaxAge(java.time.Duration maxAge) { this.maxAge = maxAge; }
        public java.time.Duration getClockSkew() { return clockSkew; }
        public void setClockSkew(java.time.Duration clockSkew) { this.clockSkew = clockSkew; }
        public boolean isDetectDuplicates() { return detectDuplicates; }
        public void setDetectDuplicates(boolean detectDuplicates) { this.detectDuplicates = detectDuplicates; }
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public ProtectionMode getMode() {
        return mode;
    }

    public void setMode(ProtectionMode mode) {
        this.mode = mode;
    }

    public InboundPolicy getInboundPolicy() {
        return inboundPolicy;
    }

    public void setInboundPolicy(InboundPolicy inboundPolicy) {
        this.inboundPolicy = inboundPolicy;
    }

    public String getJwsAlgorithm() {
        return jwsAlgorithm;
    }

    public void setJwsAlgorithm(String jwsAlgorithm) {
        this.jwsAlgorithm = jwsAlgorithm;
    }

    public String getJweAlgorithm() {
        return jweAlgorithm;
    }

    public void setJweAlgorithm(String jweAlgorithm) {
        this.jweAlgorithm = jweAlgorithm;
    }

    public String getEncryptionMethod() {
        return encryptionMethod;
    }

    public void setEncryptionMethod(String encryptionMethod) {
        this.encryptionMethod = encryptionMethod;
    }

    public Keys getKeys() {
        return keys;
    }

    /** Key sources. Set either the two JWKS documents or the key store and trust store. */
    public static class Keys {

        /**
         * Pinned partner keys: kid to base64url SHA-256 JWK thumbprint (as mle-keytool import prints it).
         * Kept here, in reviewed config, apart from the keys in Vault. When set, a partner key whose kid is
         * not pinned or whose thumbprint differs is not trusted.
         */
        private java.util.Map<String, String> pinnedThumbprints = new java.util.LinkedHashMap<>();

        /**
         * PEM files with CA certificates (e.g. the Venafi issuing CA). When set, every partner key needs an
         * x5c chain that validates to one of them.
         */
        private java.util.List<Resource> peerTrustAnchors = new java.util.ArrayList<>();

        public java.util.Map<String, String> getPinnedThumbprints() { return pinnedThumbprints; }
        public void setPinnedThumbprints(java.util.Map<String, String> pins) { this.pinnedThumbprints = pins; }
        public java.util.List<Resource> getPeerTrustAnchors() { return peerTrustAnchors; }
        public void setPeerTrustAnchors(java.util.List<Resource> anchors) { this.peerTrustAnchors = anchors; }

        /** JWKS with this application's private keys (signing and decryption). */
        private Resource ownJwks;

        /** JWKS with the peer's public keys (verification and encryption). */
        private Resource peerJwks;

        /** kid (or key store alias) of the own signing key. Optional when there is only one. */
        private String signingKeyId;

        /**
         * kid (or trust store alias) of the default peer encryption key. Optional when there is only
         * one. Routes (mle.routes[].encrypt-to) override it per destination.
         */
        private String encryptionKeyId;

        private final Store keyStore = new Store();

        private final Store trustStore = new Store();

        private final Vault vault = new Vault();

        private final Hsm hsm = new Hsm();

        /** Keys from HashiCorp Vault's KV secrets engine. Used when mle.keys.vault.address is set. */
        public Vault getVault() {
            return vault;
        }

        /**
         * Own private keys in a hardware security module (PKCS#11). Used when mle.keys.hsm.enabled is
         * true; partner keys then come from peer-jwks, trust-store or Vault (peer-secret-path).
         */
        public Hsm getHsm() {
            return hsm;
        }

        public Resource getOwnJwks() {
            return ownJwks;
        }

        public void setOwnJwks(Resource ownJwks) {
            this.ownJwks = ownJwks;
        }

        public Resource getPeerJwks() {
            return peerJwks;
        }

        public void setPeerJwks(Resource peerJwks) {
            this.peerJwks = peerJwks;
        }

        public String getSigningKeyId() {
            return signingKeyId;
        }

        public void setSigningKeyId(String signingKeyId) {
            this.signingKeyId = signingKeyId;
        }

        public String getEncryptionKeyId() {
            return encryptionKeyId;
        }

        public void setEncryptionKeyId(String encryptionKeyId) {
            this.encryptionKeyId = encryptionKeyId;
        }

        /** Own private keys as a PKCS12/JKS key store; alias becomes kid. */
        public Store getKeyStore() {
            return keyStore;
        }

        /** Peer certificates as a PKCS12/JKS trust store; alias becomes kid. */
        public Store getTrustStore() {
            return trustStore;
        }
    }

    public static class Hsm {

        /** Load the own signing and decryption keys from the HSM. */
        private boolean enabled;

        /**
         * SunPKCS11 configuration: a file path, or the configuration inline starting with "--".
         * Alternative to library and slot.
         */
        private String config;

        /** Path of the vendor's PKCS#11 library, e.g. /opt/safenet/lunaclient/lib/libCryptoki2_64.so. */
        private String library;

        /** PKCS#11 slot id. Leave unset to use slot-list-index. */
        private Long slot;

        /** Index in the list of slots with a token, used when slot is unset. */
        private int slotListIndex = 0;

        /**
         * Name of an installed vendor JCA provider (e.g. LunaProvider) to use instead of SunPKCS11.
         * Set key-store-type to match.
         */
        private String provider;

        /** Key store type of the provider. */
        private String keyStoreType = "PKCS11";

        /** User PIN of the token. Inject it from the environment or a secret store, never commit it. */
        private String pin;

        /** Only load these key aliases (kids); startup fails if one is missing. Default: all key entries. */
        private java.util.List<String> keyIds = new java.util.ArrayList<>();

        /** How RSA-OAEP is decrypted: auto, native (provider's OAEP only) or raw-rsa (HSM raw RSA, padding in software). */
        private io.mle.core.key.hsm.HsmKeyProvider.OaepMode oaepMode = io.mle.core.key.hsm.HsmKeyProvider.OaepMode.AUTO;

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public String getConfig() { return config; }
        public void setConfig(String config) { this.config = config; }
        public String getLibrary() { return library; }
        public void setLibrary(String library) { this.library = library; }
        public Long getSlot() { return slot; }
        public void setSlot(Long slot) { this.slot = slot; }
        public int getSlotListIndex() { return slotListIndex; }
        public void setSlotListIndex(int slotListIndex) { this.slotListIndex = slotListIndex; }
        public String getProvider() { return provider; }
        public void setProvider(String provider) { this.provider = provider; }
        public String getKeyStoreType() { return keyStoreType; }
        public void setKeyStoreType(String keyStoreType) { this.keyStoreType = keyStoreType; }
        public String getPin() { return pin; }
        public void setPin(String pin) { this.pin = pin; }
        public java.util.List<String> getKeyIds() { return keyIds; }
        public void setKeyIds(java.util.List<String> keyIds) { this.keyIds = keyIds; }
        public io.mle.core.key.hsm.HsmKeyProvider.OaepMode getOaepMode() { return oaepMode; }
        public void setOaepMode(io.mle.core.key.hsm.HsmKeyProvider.OaepMode oaepMode) { this.oaepMode = oaepMode; }
    }

    public static class Vault {

        /** Vault address, e.g. https://vault.example.com:8200. */
        private String address;

        /** Vault token. Use either this or role-id and secret-id. */
        private String token;

        /** AppRole role id. */
        private String roleId;

        /** AppRole secret id. */
        private String secretId;

        /** AppRole auth mount. */
        private String appRoleMount = "approle";

        /** Vault Enterprise namespace. */
        private String namespace;

        /** KV secrets engine mount. */
        private String mount = "secret";

        /** KV secrets engine version (1 or 2). */
        private int kvVersion = 2;

        /** Secret path inside the mount holding the own (and by default the peer) JWKS. */
        private String secretPath;

        /** Optional separate secret path for the peer's public JWKS. */
        private String peerSecretPath;

        /** Field holding this application's private JWKS. */
        private String ownKeysField = "own-jwks";

        /** Field holding the peer's public JWKS. */
        private String peerKeysField = "peer-jwks";

        /** How often keys are re-read from Vault. */
        private java.time.Duration refreshInterval = java.time.Duration.ofMinutes(5);

        /** How long the last keys are used while Vault is unreachable; then key lookups fail closed. */
        private java.time.Duration maxStaleness = java.time.Duration.ofHours(24);

        /** Allow an http:// Vault address (local development only; the token travels in clear). */
        private boolean allowInsecure;

        public java.time.Duration getMaxStaleness() { return maxStaleness; }
        public void setMaxStaleness(java.time.Duration maxStaleness) { this.maxStaleness = maxStaleness; }
        public boolean isAllowInsecure() { return allowInsecure; }
        public void setAllowInsecure(boolean allowInsecure) { this.allowInsecure = allowInsecure; }

        public String getAddress() { return address; }
        public void setAddress(String address) { this.address = address; }
        public String getToken() { return token; }
        public void setToken(String token) { this.token = token; }
        public String getRoleId() { return roleId; }
        public void setRoleId(String roleId) { this.roleId = roleId; }
        public String getSecretId() { return secretId; }
        public void setSecretId(String secretId) { this.secretId = secretId; }
        public String getAppRoleMount() { return appRoleMount; }
        public void setAppRoleMount(String appRoleMount) { this.appRoleMount = appRoleMount; }
        public String getNamespace() { return namespace; }
        public void setNamespace(String namespace) { this.namespace = namespace; }
        public String getMount() { return mount; }
        public void setMount(String mount) { this.mount = mount; }
        public int getKvVersion() { return kvVersion; }
        public void setKvVersion(int kvVersion) { this.kvVersion = kvVersion; }
        public String getSecretPath() { return secretPath; }
        public void setSecretPath(String secretPath) { this.secretPath = secretPath; }
        public String getPeerSecretPath() { return peerSecretPath; }
        public void setPeerSecretPath(String peerSecretPath) { this.peerSecretPath = peerSecretPath; }
        public String getOwnKeysField() { return ownKeysField; }
        public void setOwnKeysField(String ownKeysField) { this.ownKeysField = ownKeysField; }
        public String getPeerKeysField() { return peerKeysField; }
        public void setPeerKeysField(String peerKeysField) { this.peerKeysField = peerKeysField; }
        public java.time.Duration getRefreshInterval() { return refreshInterval; }
        public void setRefreshInterval(java.time.Duration refreshInterval) { this.refreshInterval = refreshInterval; }
    }

    public static class Store {

        private Resource location;

        private String type = "PKCS12";

        private String password;

        /** Password of private key entries. Defaults to the store password. */
        private String keyPassword;


        public Resource getLocation() {
            return location;
        }

        public void setLocation(Resource location) {
            this.location = location;
        }

        public String getType() {
            return type;
        }

        public void setType(String type) {
            this.type = type;
        }

        public String getPassword() {
            return password;
        }

        public void setPassword(String password) {
            this.password = password;
        }

        public String getKeyPassword() {
            return keyPassword;
        }

        public void setKeyPassword(String keyPassword) {
            this.keyPassword = keyPassword;
        }
    }
}

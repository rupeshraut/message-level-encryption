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
 * </pre>
 */
@ConfigurationProperties(prefix = "mle")
public class MleProperties {

    /** Global on/off switch. Interceptors pass payloads through untouched when false. */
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
         * cache for a single instance. Off by default: broker redelivery (Kafka/MQ) would be rejected.
         */
        private boolean detectDuplicates = false;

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

        /** JWKS with this application's private keys (signing and decryption). */
        private Resource ownJwks;

        /** JWKS with the peer's public keys (verification and encryption). */
        private Resource peerJwks;

        /** kid (or key store alias) of the own signing key. Optional when there is only one. */
        private String signingKeyId;

        /** kid (or trust store alias) of the peer encryption key. Optional when there is only one. */
        private String encryptionKeyId;

        private final Store keyStore = new Store();

        private final Store trustStore = new Store();

        private final Vault vault = new Vault();

        /** Keys from HashiCorp Vault's KV secrets engine. Used when mle.keys.vault.address is set. */
        public Vault getVault() {
            return vault;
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

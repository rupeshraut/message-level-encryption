package io.mle.core;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEDecrypter;
import com.nimbusds.jose.JWEEncrypter;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.AESDecrypter;
import com.nimbusds.jose.crypto.AESEncrypter;
import com.nimbusds.jose.crypto.DirectDecrypter;
import com.nimbusds.jose.crypto.DirectEncrypter;
import com.nimbusds.jose.crypto.ECDHDecrypter;
import com.nimbusds.jose.crypto.ECDHEncrypter;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jose.crypto.RSADecrypter;
import com.nimbusds.jose.crypto.RSAEncrypter;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import com.nimbusds.jose.jwk.RSAKey;
import io.mle.core.MleException.Reason;
import io.mle.core.key.KeyProvider;
import io.mle.core.key.PrivateKeyCrypto;
import io.mle.core.route.Destination;
import io.mle.core.route.Route;
import io.mle.core.route.Routes;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.UUID;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.BooleanSupplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Default {@link PayloadProtector} built on Nimbus JOSE+JWT. Create it with {@link PayloadProtector#builder()}. */
final class JosePayloadProtector implements PayloadProtector {

    private static final Logger log = LoggerFactory.getLogger(JosePayloadProtector.class);

    /** Content type of a JWE whose plaintext is a compact JWS (RFC 7515 section 9.2.1). */
    static final String NESTED_CONTENT_TYPE = "JOSE";

    /** Header carrying the send time in seconds since the epoch (replay protection). */
    static final String ISSUED_AT = "iat";

    /** Header carrying a random per-message id (replay protection). */
    static final String MESSAGE_ID = "jti";

    /**
     * Signed header naming the intended recipient ("recipient JWK thumbprint"): the RFC 7638 SHA-256 thumbprint of the key the
     * message is encrypted to. Stops a recipient from re-encrypting a signed message to someone else.
     */
    static final String AUDIENCE = "rjkt";

    /** Signed header naming the Kafka topic or JMS queue/topic the message was sent to ({@code kind:name}). */
    static final String DESTINATION = "dst";

    private final KeyProvider keys;
    private final ProtectionMode mode;
    private final BooleanSupplier enabled;
    private final InboundPolicy inboundPolicy;
    private final JWSAlgorithm jwsAlgorithm;
    private final JWEAlgorithm jweAlgorithm;
    private final EncryptionMethod encryptionMethod;
    private final Set<JWSAlgorithm> allowedJws;
    private final Set<JWEAlgorithm> allowedJwe;
    private final Set<EncryptionMethod> allowedEnc;
    private final Duration maxAge;
    private final Duration skew;
    private final ReplayCache replayCache;
    private final Duration duplicateRetention;
    private final boolean detectDuplicates;
    private final DuplicateMarking duplicateMarking;
    private final Clock clock;
    private final Routes routes;
    private final boolean requireBinding;
    private final boolean bindDestination;
    private final boolean strictRoutes;
    private final CryptoCache crypto = new CryptoCache();

    JosePayloadProtector(PayloadProtector.Builder b) {
        this.keys = b.keyProvider;
        this.mode = b.mode;
        this.enabled = b.enabled;
        this.inboundPolicy = b.inboundPolicy;
        this.jwsAlgorithm = b.jwsAlgorithm;
        this.jweAlgorithm = b.jweAlgorithm;
        this.encryptionMethod = b.encryptionMethod;
        this.allowedJws = b.allowedJwsAlgorithms;
        this.allowedJwe = b.allowedJweAlgorithms;
        this.allowedEnc = b.allowedEncryptionMethods;
        this.maxAge = b.maxMessageAge == null || b.maxMessageAge.isZero() ? null : b.maxMessageAge;
        this.skew = b.clockSkew;
        this.replayCache = b.replayCache;
        this.duplicateRetention = b.duplicateRetention;
        this.detectDuplicates = b.detectDuplicates != null ? b.detectDuplicates : b.replayCache != null;
        this.duplicateMarking = b.duplicateMarking;
        this.clock = b.clock;
        this.routes = b.routes;
        this.requireBinding = b.requireBinding;
        this.bindDestination = b.bindDestination;
        if (mode == ProtectionMode.ENCRYPT_ONLY) {
            log.warn("Protection mode ENCRYPT_ONLY: inbound messages are not signed, so anyone holding this"
                    + " application's public encryption key can send accepted messages. Use SIGN_THEN_ENCRYPT.");
        } else if (mode == ProtectionMode.SIGN_ONLY) {
            log.warn("Protection mode SIGN_ONLY: payloads travel in clear (signed, not encrypted).");
        }
        this.strictRoutes = b.strictRoutes != null ? b.strictRoutes
                : b.routes.routes().stream().anyMatch(r -> !r.acceptFromPatterns().isEmpty());
    }

    @Override
    public boolean isEnabled() {
        return enabled.getAsBoolean();
    }

    @Override
    public InboundPolicy inboundPolicy() {
        return inboundPolicy;
    }

    @Override
    public boolean requiresBinding() {
        return requireBinding;
    }

    @Override
    public ProtectionMode mode() {
        return mode;
    }

    @Override
    public Routes routes() {
        return routes;
    }

    // ----------------------------------------------------------------- routing

    @Override
    public boolean isEnabled(Destination destination) {
        return isEnabled() && routes.resolve(destination).map(Route::isEnabled).orElse(true);
    }

    @Override
    public InboundPolicy inboundPolicy(Destination destination) {
        // The on/off switches only control outbound protection. Accepting clear payloads always needs
        // an explicit OPTIONAL policy, so flipping a switch never turns off inbound authentication.
        InboundPolicy override = routes.resolve(destination).map(Route::inboundPolicyOverride).orElse(null);
        return override != null ? override : inboundPolicy;
    }

    @Override
    public String protect(Destination destination, byte[] payload, Map<String, Object> headers) {
        return protect(routes.resolve(destination).map(Route::encryptToKeyId).orElse(null), destination, payload, headers);
    }

    @Override
    public UnprotectedPayload unprotectWithHeaders(Destination destination, String jose) {
        return unprotect(jose, routes.resolve(destination).orElse(null), destination);
    }

    @Override
    public String protectReply(Destination destination, UnprotectedPayload request, byte[] payload,
                               Map<String, Object> headers) {
        return protectFor(replyKeyId(destination, request), payload, headers);
    }

    /** Explicit mapping, then -sig- to -enc- derivation (if that key exists), then the route, then the default. */
    String replyKeyId(Destination destination, UnprotectedPayload request) {
        String signer = request == null ? null : request.signerKeyId();
        String kid = routes.explicitReplyKey(signer);
        if (kid != null) {
            return kid;
        }
        String derived = routes.derivedReplyKey(signer);
        if (derived != null && hasPeerEncryptionKey(derived)) {
            return derived;
        }
        return routes.resolve(destination).map(Route::encryptToKeyId).orElse(null);
    }

    private boolean hasPeerEncryptionKey(String kid) {
        try {
            keys.encryptionKey(kid);
            return true;
        } catch (MleException e) {
            return false;
        }
    }

    @Override
    public void confirmProcessed(PendingReplayMark mark) {
        if (mark == null || replayCache == null) {
            return;
        }
        if (!replayCache.markIfFirstSeen(mark.messageId(), mark.expiresAt())) {
            log.warn("Message id {} was processed more than once (two consumers handled it at the same time)",
                    mark.messageId());
        }
    }

    // ---------------------------------------------------------------- outbound

    @Override
    public String protect(byte[] payload, Map<String, Object> headers) {
        return protect(null, null, payload, headers);
    }

    @Override
    public String protectFor(String recipientKeyId, byte[] payload, Map<String, Object> headers) {
        return protect(recipientKeyId, null, payload, headers);
    }

    private String protect(String recipientKeyId, Destination destination, byte[] payload, Map<String, Object> headers) {
        Objects.requireNonNull(payload, "payload");
        Objects.requireNonNull(headers, "headers");
        rejectRegisteredNames(headers);
        Map<String, Object> signed = new LinkedHashMap<>(headers);
        signed.put(ISSUED_AT, clock.instant().getEpochSecond());
        signed.put(MESSAGE_ID, UUID.randomUUID().toString());
        String dst = brokerName(destination);
        if (dst != null) {
            signed.put(DESTINATION, dst);
        }
        if (mode == ProtectionMode.SIGN_ONLY) {
            return sign(payload, signed);
        }
        JWK recipient = recipientKeyId == null ? keys.encryptionKey() : keys.encryptionKey(recipientKeyId);
        signed.put(AUDIENCE, thumbprint(recipient));
        return switch (mode) {
            case ENCRYPT_ONLY -> encrypt(new Payload(payload), null, signed, recipient);
            case SIGN_THEN_ENCRYPT ->
                    encrypt(new Payload(sign(payload, signed)), NESTED_CONTENT_TYPE, Map.of(), recipient);
            case SIGN_ONLY -> throw new IllegalStateException();
        };
    }

    /** {@code kind:name} for Kafka and JMS destinations, {@code null} otherwise (HTTP paths change at gateways). */
    private String brokerName(Destination d) {
        if (!bindDestination || d == null || d.kind() == Destination.Kind.HTTP_URL || d.kind() == Destination.Kind.HTTP_PATH) {
            return null;
        }
        return d.toString();
    }

    private static String thumbprint(JWK key) {
        try {
            return key.computeThumbprint().toString();
        } catch (JOSEException e) {
            throw new MleException(Reason.KEY_NOT_FOUND, "Cannot compute the thumbprint of key '" + key.getKeyID() + "'", e);
        }
    }

    private String sign(byte[] payload, Map<String, Object> headers) {
        JWK key = keys.signingKey();
        JWSAlgorithm alg = jwsAlgorithm != null ? jwsAlgorithm : Algorithms.defaultJwsAlgorithm(key);
        JWSHeader header = new JWSHeader.Builder(alg)
                .keyID(key.getKeyID())
                .customParams(headers.isEmpty() ? null : headers)
                .build();
        JWSObject jws = new JWSObject(header, new Payload(payload));
        try {
            jws.sign(crypto.get("sign", alg.getName(), key, this::signer));
        } catch (JOSEException e) {
            throw new MleException(Reason.PROTECTION_FAILED, "Signing with " + alg + " failed: " + e.getMessage(), e);
        }
        return jws.serialize();
    }

    private String encrypt(Payload payload, String contentType, Map<String, Object> headers, JWK key) {
        JWEAlgorithm alg = jweAlgorithm != null ? jweAlgorithm : Algorithms.defaultJweAlgorithm(key);
        JWEHeader header = new JWEHeader.Builder(alg, encryptionMethod)
                .keyID(key.getKeyID())
                .contentType(contentType)
                .customParams(headers.isEmpty() ? null : headers)
                .build();
        JWEObject jwe = new JWEObject(header, payload);
        try {
            jwe.encrypt(crypto.get("encrypt", alg.getName(), key, k -> encrypter(k, alg)));
        } catch (JOSEException e) {
            throw new MleException(Reason.PROTECTION_FAILED,
                    "Encryption with " + alg + "/" + encryptionMethod + " failed: " + e.getMessage(), e);
        }
        return jwe.serialize();
    }

    // ----------------------------------------------------------------- inbound

    @Override
    public UnprotectedPayload unprotectWithHeaders(String jose) {
        return unprotect(jose, null, null);
    }

    private UnprotectedPayload unprotect(String jose, Route route, Destination destination) {
        if (jose == null || jose.isBlank()) {
            throw new MleException(Reason.MALFORMED, "Empty JOSE input");
        }
        String compact = jose.strip();
        int dots = countDots(compact);
        try {
            return switch (mode) {
                case SIGN_ONLY -> {
                    expectParts(dots, 2, "JWS");
                    yield checked(verify(compact, false), null, route, destination);
                }
                case ENCRYPT_ONLY -> {
                    expectParts(dots, 4, "JWE");
                    Decrypted d = decrypt(compact);
                    yield checked(new UnprotectedPayload(d.jwe().getPayload().toBytes(),
                            d.jwe().getHeader().getCustomParams(), null, false, true), d.key(), route, destination);
                }
                case SIGN_THEN_ENCRYPT -> {
                    expectParts(dots, 4, "JWE");
                    Decrypted d = decrypt(compact);
                    String inner = d.jwe().getPayload().toString();
                    if (countDots(inner) != 2) {
                        throw new MleException(Reason.MALFORMED, "Decrypted content is not a signed JWS");
                    }
                    yield checked(verify(inner, true), d.key(), route, destination);
                }
            };
        } catch (MleException e) {
            log.debug("Unprotect failed: {} {}", e.reason(), e.getMessage());
            throw e;
        }
    }

    private record Decrypted(JWEObject jwe, JWK key) {
    }

    /** Binding (recipient, destination), then sender allow-list, then freshness and replay. */
    private UnprotectedPayload checked(UnprotectedPayload result, JWK decryptionKey, Route route, Destination destination) {
        checkBinding(result, decryptionKey, route != null && Boolean.FALSE.equals(route.bindDestinationOverride())
                ? null : destination);
        return checkFreshness(checkSender(result, route, destination), route, destination);
    }

    private void checkBinding(UnprotectedPayload result, JWK decryptionKey, Destination destination) {
        if (decryptionKey != null) {
            Object aud = result.headers().get(AUDIENCE);
            if (aud == null) {
                if (requireBinding) {
                    throw new MleException(Reason.MISDIRECTED, "Message names no recipient ('" + AUDIENCE + "')");
                }
            } else if (!aud.equals(thumbprint(decryptionKey))) {
                throw new MleException(Reason.MISDIRECTED,
                        "Message was signed for another recipient; it was re-encrypted to key '" + decryptionKey.getKeyID() + "'");
            }
        }
        String expected = brokerName(destination);
        if (expected != null) {
            Object dst = result.headers().get(DESTINATION);
            if (dst == null) {
                if (requireBinding) {
                    throw new MleException(Reason.MISDIRECTED, "Message names no destination ('" + DESTINATION + "')");
                }
            } else if (!expected.equals(dst) && !isRetryOrDeadLetter(expected, dst.toString())) {
                throw new MleException(Reason.MISDIRECTED, "Message was sent to " + dst + ", received on " + expected);
            }
        }
    }

    /**
     * Spring Kafka copies failed records unchanged to {@code <topic>-retry[-n]} and {@code <topic>-dlt}
     * (or {@code <topic>.DLT}); those still carry the original topic.
     */
    private static boolean isRetryOrDeadLetter(String received, String sent) {
        return sent.startsWith(Destination.Kind.KAFKA_TOPIC + ":")
                && (received.equals(sent + "-dlt") || received.equals(sent + ".DLT")
                    || received.equals(sent + "-retry") || received.startsWith(sent + "-retry-"));
    }

    private Decrypted decrypt(String compact) {
        JWEObject jwe;
        try {
            jwe = JWEObject.parse(compact);
        } catch (ParseException e) {
            throw new MleException(Reason.MALFORMED, "Invalid JWE: " + e.getMessage(), e);
        }
        JWEHeader header = jwe.getHeader();
        if (!allowedJwe.contains(header.getAlgorithm())) {
            throw new MleException(Reason.ALGORITHM_NOT_ALLOWED, "JWE alg " + header.getAlgorithm() + " is not allowed");
        }
        if (!allowedEnc.contains(header.getEncryptionMethod())) {
            throw new MleException(Reason.ALGORITHM_NOT_ALLOWED,
                    "JWE enc " + header.getEncryptionMethod() + " is not allowed");
        }
        JWK key = keys.decryptionKey(header);
        try {
            jwe.decrypt(crypto.get("decrypt", header.getAlgorithm().getName(), key,
                    k -> ownDecrypter(k, header.getAlgorithm())));
        } catch (JOSEException e) {
            throw new MleException(Reason.DECRYPTION_FAILED, "JWE decryption failed: " + e.getMessage(), e);
        }
        return new Decrypted(jwe, key);
    }

    private UnprotectedPayload verify(String compact, boolean encrypted) {
        JWSObject jws;
        try {
            jws = JWSObject.parse(compact);
        } catch (ParseException e) {
            throw new MleException(Reason.MALFORMED, "Invalid JWS: " + e.getMessage(), e);
        }
        JWSHeader header = jws.getHeader();
        if (!allowedJws.contains(header.getAlgorithm())) {
            throw new MleException(Reason.ALGORITHM_NOT_ALLOWED, "JWS alg " + header.getAlgorithm() + " is not allowed");
        }
        JWK key = keys.verificationKey(header);
        boolean valid;
        try {
            valid = jws.verify(crypto.get("verify", "", key, JosePayloadProtector::verifier));
        } catch (JOSEException e) {
            throw new MleException(Reason.SIGNATURE_INVALID, "JWS verification failed: " + e.getMessage(), e);
        }
        if (!valid) {
            throw new MleException(Reason.SIGNATURE_INVALID, "JWS signature is invalid");
        }
        return new UnprotectedPayload(jws.getPayload().toBytes(), header.getCustomParams(), header.getKeyID(), true,
                encrypted);
    }

    // ----------------------------------------------------------------- helpers

    int cachedCryptoObjects() {
        return crypto.size();
    }

    /** Sender allow-list, checked before the replay store is touched so rejected senders use no entries. */
    private UnprotectedPayload checkSender(UnprotectedPayload result, Route route, Destination destination) {
        if (strictRoutes && destination != null) {
            if (route == null) {
                throw new MleException(Reason.SENDER_NOT_ALLOWED, "No route for " + destination
                        + ": with routes configured, unrouted destinations accept no sender");
            }
            if (route.acceptFromPatterns().isEmpty()) {
                throw new MleException(Reason.SENDER_NOT_ALLOWED, route + " has no accept-from list, so it accepts no sender"
                        + " (use accept-from \"**\" to accept every partner)");
            }
        }
        if (route != null && !route.accepts(result.signerKeyId())) {
            throw new MleException(Reason.SENDER_NOT_ALLOWED, "Signer '" + result.signerKeyId()
                    + "' is not allowed on " + destination + " (accepts " + route.acceptFromPatterns() + ")");
        }
        return result;
    }

    /**
     * Checks iat against the age window and jti against the replay cache, with the route's overrides.
     * Runs only after signature/decryption checks.
     */
    private UnprotectedPayload checkFreshness(UnprotectedPayload result, Route route, Destination destination) {
        Duration age = maxAge;
        boolean duplicates = detectDuplicates;
        DuplicateMarking marking = duplicateMarking;
        if (route != null) {
            if (route.duplicateMarkingOverride() != null) {
                marking = route.duplicateMarkingOverride();
            }
            if (route.maxMessageAgeOverride() != null) {
                age = route.maxMessageAgeOverride().isZero() ? null : route.maxMessageAgeOverride();
            }
            if (route.detectDuplicatesOverride() != null) {
                duplicates = route.detectDuplicatesOverride();
            }
        }
        Instant now = clock.instant();
        Instant expiresAt = null;
        if (age != null) {
            Object iatValue = result.headers().get(ISSUED_AT);
            if (!(iatValue instanceof Number iatNumber)) {
                throw new MleException(Reason.EXPIRED, "Message has no '" + ISSUED_AT + "' timestamp");
            }
            Instant issuedAt = Instant.ofEpochSecond(iatNumber.longValue());
            if (issuedAt.isAfter(now.plus(skew))) {
                throw new MleException(Reason.EXPIRED, "Message timestamp " + issuedAt + " is in the future");
            }
            expiresAt = issuedAt.plus(age).plus(skew);
            if (now.isAfter(expiresAt)) {
                throw new MleException(Reason.EXPIRED, "Message from " + issuedAt + " is older than " + age);
            }
        }
        if (duplicates) {
            if (replayCache == null) {
                throw new MleException(Reason.REPLAYED, "Route " + route + " asks for duplicate detection but no ReplayCache is configured");
            }
            Object jti = result.headers().get(MESSAGE_ID);
            if (!(jti instanceof String id) || id.isBlank()) {
                throw new MleException(Reason.REPLAYED, "Message has no '" + MESSAGE_ID + "' id");
            }
            // Without an age window, ids are kept for the retention period (default 7 days).
            Instant keepUntil = expiresAt != null ? expiresAt : now.plus(duplicateRetention);
            if (marking == DuplicateMarking.AUTO) {
                boolean broker = destination != null && destination.kind() != Destination.Kind.HTTP_PATH
                        && destination.kind() != Destination.Kind.HTTP_URL;
                marking = broker && replayCache.supportsLookup() ? DuplicateMarking.AFTER_PROCESSING : DuplicateMarking.ON_RECEIVE;
            }
            if (marking == DuplicateMarking.AFTER_PROCESSING) {
                // Check only; the id is recorded by confirmProcessed once the listener succeeded.
                if (replayCache.isSeen(id)) {
                    throw new MleException(Reason.REPLAYED, "Message id " + id + " was already processed");
                }
                return result.withPendingMark(new PendingReplayMark(id, keepUntil));
            }
            if (!replayCache.markIfFirstSeen(id, keepUntil)) {
                throw new MleException(Reason.REPLAYED, "Message id " + id + " was already received");
            }
        }
        return result;
    }

    private static void rejectRegisteredNames(Map<String, Object> headers) {
        for (String name : headers.keySet()) {
            if (ISSUED_AT.equals(name) || MESSAGE_ID.equals(name) || AUDIENCE.equals(name) || DESTINATION.equals(name)
                    || JWSHeader.getRegisteredParameterNames().contains(name)
                    || JWEHeader.getRegisteredParameterNames().contains(name)) {
                throw new IllegalArgumentException("'" + name + "' is a registered JOSE header and cannot be set as a custom header");
            }
        }
    }

    private static int countDots(String s) {
        int n = 0;
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) == '.') {
                n++;
            }
        }
        return n;
    }

    private static void expectParts(int dots, int expectedDots, String type) {
        if (dots != expectedDots) {
            throw new MleException(Reason.MALFORMED,
                    "Expected a compact " + type + " with " + (expectedDots + 1) + " parts, got " + (dots + 1));
        }
    }

    private JWSSigner signer(JWK key) throws JOSEException {
        PrivateKeyCrypto custom = keys.privateKeyCrypto();
        if (custom != null) {
            JWSSigner signer = custom.signer(key);
            if (signer != null) {
                return signer;
            }
        }
        return defaultSigner(key);
    }

    private JWEDecrypter ownDecrypter(JWK key, JWEAlgorithm alg) throws JOSEException {
        PrivateKeyCrypto custom = keys.privateKeyCrypto();
        if (custom != null) {
            JWEDecrypter decrypter = custom.decrypter(key, alg);
            if (decrypter != null) {
                return decrypter;
            }
        }
        return decrypter(key, alg);
    }

    private static JWSSigner defaultSigner(JWK key) throws JOSEException {
        if (key instanceof RSAKey rsa) {
            // toPrivateKey() also returns a non-exportable handle (PKCS#11 / HSM) that has no RSA key material.
            java.security.PrivateKey pk = rsa.toPrivateKey();
            RSASSASigner signer = new RSASSASigner(pk);
            java.security.Provider hsm = hsmProvider(pk);
            if (hsm != null) {
                signer.getJCAContext().setProvider(hsm);
            }
            return signer;
        }
        if (key instanceof ECKey ec) {
            java.security.PrivateKey pk = ec.toPrivateKey();
            java.security.Provider hsm = hsmProvider(pk);
            if (hsm == null) {
                return new ECDSASigner(ec);
            }
            ECDSASigner signer = new ECDSASigner(pk, ec.getCurve());
            signer.getJCAContext().setProvider(hsm);
            return signer;
        }
        if (key instanceof OctetSequenceKey oct) {
            return new MACSigner(oct);
        }
        throw new MleException(Reason.PROTECTION_FAILED, "Unsupported signing key type " + key.getKeyType());
    }

    /**
     * For a private key that is only a handle into an HSM (not an {@code RSAPrivateKey}), the installed
     * provider that can use it, so Nimbus runs the operation there. {@code null} for ordinary keys.
     */
    static java.security.Provider hsmProvider(java.security.PrivateKey key) {
        if (key == null || key instanceof java.security.interfaces.RSAPrivateKey
                || key instanceof java.security.interfaces.ECPrivateKey) {
            return null;
        }
        String probe = "EC".equals(key.getAlgorithm()) ? "SHA256withECDSA" : "SHA256withRSA";
        for (java.security.Provider p : java.security.Security.getProviders()) {
            try {
                java.security.Signature.getInstance(probe, p).initSign(key);
                return p;
            } catch (java.security.GeneralSecurityException | RuntimeException e) {
                // not this one
            }
        }
        return null;
    }

    private static JWSVerifier verifier(JWK key) throws JOSEException {
        if (key instanceof RSAKey rsa) {
            return new RSASSAVerifier(rsa);
        }
        if (key instanceof ECKey ec) {
            return new ECDSAVerifier(ec);
        }
        if (key instanceof OctetSequenceKey oct) {
            return new MACVerifier(oct);
        }
        throw new MleException(Reason.KEY_NOT_FOUND, "Unsupported verification key type " + key.getKeyType());
    }

    private static JWEEncrypter encrypter(JWK key, JWEAlgorithm alg) throws JOSEException {
        if (key instanceof RSAKey rsa) {
            return new RSAEncrypter(rsa);
        }
        if (key instanceof ECKey ec) {
            return new ECDHEncrypter(ec);
        }
        if (key instanceof OctetSequenceKey oct) {
            return JWEAlgorithm.DIR.equals(alg) ? new DirectEncrypter(oct) : new AESEncrypter(oct);
        }
        throw new MleException(Reason.PROTECTION_FAILED, "Unsupported encryption key type " + key.getKeyType());
    }

    private static JWEDecrypter decrypter(JWK key, JWEAlgorithm alg) throws JOSEException {
        if (key instanceof RSAKey rsa) {
            java.security.PrivateKey pk = rsa.toPrivateKey();
            RSADecrypter decrypter = new RSADecrypter(pk);
            java.security.Provider hsm = hsmProvider(pk);
            if (hsm != null) {
                decrypter.getJCAContext().setKeyEncryptionProvider(hsm);
            }
            return decrypter;
        }
        if (key instanceof ECKey ec) {
            java.security.PrivateKey pk = ec.toPrivateKey();
            java.security.Provider hsm = hsmProvider(pk);
            if (hsm == null) {
                return new ECDHDecrypter(ec);
            }
            // No provider pinned: KeyAgreement.init picks the HSM's provider for the handle by itself, and
            // the AES key unwrap that follows must stay with the default providers.
            return new ECDHDecrypter(pk, null, ec.getCurve());
        }
        if (key instanceof OctetSequenceKey oct) {
            return JWEAlgorithm.DIR.equals(alg) ? new DirectDecrypter(oct) : new AESDecrypter(oct);
        }
        throw new MleException(Reason.KEY_NOT_FOUND, "Unsupported decryption key type " + key.getKeyType());
    }

}

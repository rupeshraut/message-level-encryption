package io.mle.core;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWSAlgorithm;
import io.mle.core.key.KeyProvider;
import io.mle.core.route.Destination;
import io.mle.core.route.Routes;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.regex.Pattern;

/**
 * Protects payloads with JWS and/or JWE (compact serialization) and reverses it. This is the
 * single entry point that the REST, MQ and Kafka interceptors use. It has no framework
 * dependencies; build one with {@link #builder()}. Instances are immutable and thread-safe.
 *
 * <p>Enable/disable: {@link #isEnabled()} is the global switch for <em>outbound</em> protection.
 * Interceptors send payloads in clear when it returns false. Inbound, they keep verifying protected
 * payloads and reject clear ones unless the {@link InboundPolicy} is OPTIONAL, so a switched-off
 * receiver never silently stops authenticating its senders.
 */
public interface PayloadProtector {

    /** Whether interceptors should protect and unprotect payloads right now. */
    boolean isEnabled();

    /** How interceptors treat inbound payloads that are not JOSE objects. */
    InboundPolicy inboundPolicy();

    /**
     * Whether inbound messages must carry the binding fields (signed recipient, destination, and for REST
     * responses the request id they answer). Transports use it to decide how strict to be.
     */
    default boolean requiresBinding() {
        return false;
    }

    /** What {@link #protect(byte[])} produces. */
    ProtectionMode mode();

    /** Protects {@code payload} according to {@link #mode()} and returns the JOSE compact string. */
    default String protect(byte[] payload) {
        return protect(payload, Map.of());
    }

    /**
     * Protects {@code payload} and adds {@code headers} as custom JOSE header parameters. With
     * {@link ProtectionMode#SIGN_THEN_ENCRYPT} they go into the inner, encrypted JWS header, so
     * they are signed and confidential. Registered names such as {@code alg} or {@code kid}, and the
     * replay protection names {@code iat} and {@code jti}, are rejected.
     */
    String protect(byte[] payload, Map<String, Object> headers);

    /** Verifies and/or decrypts {@code jose} and returns the original payload bytes. */
    default byte[] unprotect(String jose) {
        return unprotectWithHeaders(jose).payload();
    }

    /** Like {@link #unprotect(String)} but also returns custom headers and the signer's key id. */
    UnprotectedPayload unprotectWithHeaders(String jose);

    /**
     * Applies {@link #inboundPolicy()} and then unprotects. Payloads that do not look like JOSE
     * are returned as UTF-8 bytes (with {@code signed} and {@code encrypted} false) under
     * {@link InboundPolicy#OPTIONAL}, and rejected with reason {@code UNPROTECTED_PAYLOAD} under
     * {@link InboundPolicy#REQUIRED}. Does not look at {@link #isEnabled()}.
     */
    default UnprotectedPayload acceptInbound(String value) {
        if (looksLikeJose(value)) {
            return unprotectWithHeaders(value);
        }
        if (inboundPolicy() == InboundPolicy.OPTIONAL) {
            byte[] raw = value == null ? new byte[0] : value.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            return new UnprotectedPayload(raw, Map.of(), null, false, false);
        }
        throw new MleException(MleException.Reason.UNPROTECTED_PAYLOAD, "Inbound payload is not a JOSE object");
    }

    // ---------------------------------------------------------------- per destination
    //
    // Transports call these with the Kafka topic, JMS destination or URL of each message, so one
    // application can talk to several partners. The defaults ignore the destination, which keeps
    // custom PayloadProtector implementations working; the built-in one applies its Routes.

    /** Routes this protector applies. Empty unless configured with {@link Builder#routes}. */
    default Routes routes() {
        return Routes.none();
    }

    /** Global switch AND the route's own switch for {@code destination}. */
    default boolean isEnabled(Destination destination) {
        return isEnabled();
    }

    /**
     * The route's inbound policy for {@code destination}, or the global one. Switching a route or the
     * protector off does not change it: accepting clear payloads always needs an explicit OPTIONAL.
     */
    default InboundPolicy inboundPolicy(Destination destination) {
        return inboundPolicy();
    }

    /** Protects for {@code destination}: encrypts to the partner key of its route (or the default key). */
    default String protect(Destination destination, byte[] payload) {
        return protect(destination, payload, Map.of());
    }

    default String protect(Destination destination, byte[] payload, Map<String, Object> headers) {
        return protect(payload, headers);
    }

    /**
     * Encrypts to the peer key {@code recipientKeyId} (from the partner registry), whatever the
     * configured default. {@code null} means the default key.
     */
    default String protectFor(String recipientKeyId, byte[] payload, Map<String, Object> headers) {
        if (recipientKeyId == null) {
            return protect(payload, headers);
        }
        throw new UnsupportedOperationException(getClass().getName() + " cannot encrypt to a chosen key");
    }

    /**
     * Unprotects a payload received on {@code destination} and checks its signer against the route's
     * allow-list ({@link io.mle.core.route.Route#acceptFrom}); a signer not on it is rejected with
     * reason {@code SENDER_NOT_ALLOWED}.
     */
    default UnprotectedPayload unprotectWithHeaders(Destination destination, String jose) {
        return unprotectWithHeaders(jose);
    }

    /**
     * Records the message id of a payload whose route marks ids only after processing
     * ({@link DuplicateMarking#AFTER_PROCESSING}). Call it when the listener has finished
     * successfully; the Kafka and JMS integrations do it for you. No-op for {@code null}.
     */
    default void confirmProcessed(PendingReplayMark mark) {
    }

    /** {@link #acceptInbound(String)} with the destination's route (policy and sender allow-list). */
    default UnprotectedPayload acceptInbound(Destination destination, String value) {
        if (looksLikeJose(value)) {
            return unprotectWithHeaders(destination, value);
        }
        if (inboundPolicy(destination) == InboundPolicy.OPTIONAL) {
            byte[] raw = value == null ? new byte[0] : value.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            return new UnprotectedPayload(raw, Map.of(), null, false, false);
        }
        throw new MleException(MleException.Reason.UNPROTECTED_PAYLOAD, "Inbound payload is not a JOSE object");
    }

    /**
     * Protects a reply to {@code request} (for example a REST response), encrypting it to the key of
     * whoever signed the request. See {@link Routes} for how that key is found. {@code request} may be
     * {@code null} (a bodiless request), in which case the route of {@code destination} decides.
     */
    default String protectReply(Destination destination, UnprotectedPayload request, byte[] payload) {
        return protectReply(destination, request, payload, Map.of());
    }

    default String protectReply(Destination destination, UnprotectedPayload request, byte[] payload,
                                Map<String, Object> headers) {
        return protect(destination, payload, headers);
    }

    /**
     * Cheap structural check (no crypto) for whether {@code value} looks like a JWS or JWE compact
     * serialization. Interceptors use it with {@link InboundPolicy#OPTIONAL}.
     */
    static boolean looksLikeJose(String value) {
        if (value == null) {
            return false;
        }
        String s = value.strip();
        return s.startsWith("eyJ") && JoseShape.COMPACT.matcher(s).matches();
    }

    static Builder builder() {
        return new Builder();
    }

    /** Builder for the default Nimbus-based implementation. */
    final class Builder {
        KeyProvider keyProvider;
        ProtectionMode mode = ProtectionMode.SIGN_THEN_ENCRYPT;
        BooleanSupplier enabled = () -> true;
        InboundPolicy inboundPolicy = InboundPolicy.REQUIRED;
        JWSAlgorithm jwsAlgorithm;
        JWEAlgorithm jweAlgorithm;
        EncryptionMethod encryptionMethod = EncryptionMethod.A256GCM;
        Set<JWSAlgorithm> allowedJwsAlgorithms = Algorithms.DEFAULT_ALLOWED_JWS;
        Set<JWEAlgorithm> allowedJweAlgorithms = Algorithms.DEFAULT_ALLOWED_JWE;
        Set<EncryptionMethod> allowedEncryptionMethods = Algorithms.DEFAULT_ALLOWED_ENC;
        Duration maxMessageAge = Duration.ofMinutes(5);
        Duration clockSkew = Duration.ofSeconds(60);
        ReplayCache replayCache;
        Duration duplicateRetention = Duration.ofDays(7);
        Boolean detectDuplicates;
        DuplicateMarking duplicateMarking = DuplicateMarking.ON_RECEIVE;
        Clock clock = Clock.systemUTC();
        Routes routes = Routes.none();
        boolean requireBinding = true;
        boolean bindDestination = true;
        Boolean strictRoutes;

        private Builder() {
        }

        /** Where keys come from. Required. */
        public Builder keyProvider(KeyProvider keyProvider) {
            this.keyProvider = keyProvider;
            return this;
        }

        /** Defaults to {@link ProtectionMode#SIGN_THEN_ENCRYPT}. Inbound payloads must use the same mode. */
        public Builder mode(ProtectionMode mode) {
            this.mode = Objects.requireNonNull(mode, "mode");
            return this;
        }

        /** Fixed on/off value. Defaults to enabled. */
        public Builder enabled(boolean enabled) {
            this.enabled = () -> enabled;
            return this;
        }

        /** Dynamic on/off switch, read on every {@link #isEnabled()} call; see {@link MleSwitch}. */
        public Builder enabledWhen(BooleanSupplier enabled) {
            this.enabled = Objects.requireNonNull(enabled, "enabled");
            return this;
        }

        /** Defaults to {@link InboundPolicy#REQUIRED}. */
        public Builder inboundPolicy(InboundPolicy inboundPolicy) {
            this.inboundPolicy = Objects.requireNonNull(inboundPolicy, "inboundPolicy");
            return this;
        }

        /** Outbound signature algorithm. When unset it is derived from the signing key (RSA: PS256, EC: ES256/384/512, oct: HS256). */
        public Builder jwsAlgorithm(JWSAlgorithm alg) {
            this.jwsAlgorithm = alg;
            return this;
        }

        /** Outbound key management algorithm. When unset it is derived from the encryption key (RSA: RSA-OAEP-256, EC: ECDH-ES+A256KW, oct: A256KW). */
        public Builder jweAlgorithm(JWEAlgorithm alg) {
            this.jweAlgorithm = alg;
            return this;
        }

        /** Outbound content encryption. Defaults to A256GCM. */
        public Builder encryptionMethod(EncryptionMethod enc) {
            this.encryptionMethod = Objects.requireNonNull(enc, "enc");
            return this;
        }

        /**
         * Signature algorithms accepted inbound. Defaults to the asymmetric ones (PS*, RS*, ES*): with an
         * HMAC key the receiver could forge the sender. Add HS256/384/512 explicitly if a partner needs them.
         */
        public Builder allowedJwsAlgorithms(Set<JWSAlgorithm> algs) {
            this.allowedJwsAlgorithms = Set.copyOf(algs);
            return this;
        }

        /**
         * Key management algorithms accepted inbound. Defaults to RSA-OAEP-256/384/512 and ECDH-ES(+A*KW);
         * RSA1_5, RSA-OAEP (SHA-1), PBES2 and the shared-key ones (A*KW, A*GCMKW, dir) must be added explicitly.
         */
        public Builder allowedJweAlgorithms(Set<JWEAlgorithm> algs) {
            this.allowedJweAlgorithms = Set.copyOf(algs);
            return this;
        }

        /** Content encryption methods accepted inbound. Defaults to A128GCM, A192GCM and A256GCM. */
        public Builder allowedEncryptionMethods(Set<EncryptionMethod> encs) {
            this.allowedEncryptionMethods = Set.copyOf(encs);
            return this;
        }

        /**
         * Replay protection, part 1. Outbound messages always carry {@code iat} (seconds since the
         * epoch) and {@code jti} (random id) in the signed (or, for encrypt-only, authenticated)
         * header. Inbound messages older than this, or without {@code iat}, are rejected with reason
         * {@code EXPIRED}. Defaults to 5 minutes; {@code null} or zero turns the inbound check off.
         */
        public Builder maxMessageAge(Duration maxMessageAge) {
            this.maxMessageAge = maxMessageAge;
            return this;
        }

        /** Tolerance for clock differences between sender and receiver. Defaults to 60 seconds. */
        public Builder clockSkew(Duration clockSkew) {
            this.clockSkew = Objects.requireNonNull(clockSkew, "clockSkew");
            return this;
        }

        /**
         * Replay protection, part 2: rejects a {@code jti} seen before within the age window, with
         * reason {@code REPLAYED}. Off by default; use {@link InMemoryReplayCache} for one instance
         * or a shared one ({@link JdbcReplayCache}, {@link SetIfAbsentReplayCache} for Redis) for
         * several instances. Also used by routes that turn duplicate detection on
         * ({@link io.mle.core.route.Route#detectDuplicates}). Ids are kept until the message's age
         * window ends, or for {@link #duplicateRetention} where there is no age window.
         */
        public Builder replayCache(ReplayCache replayCache) {
            this.replayCache = replayCache;
            return this;
        }

        /**
         * Global duplicate check. Defaults to on when a {@link #replayCache} is set. Turn it off to use
         * the cache only on routes that ask for it ({@link io.mle.core.route.Route#detectDuplicates}).
         */
        public Builder detectDuplicates(boolean detect) {
            this.detectDuplicates = detect;
            return this;
        }

        /**
         * When the duplicate check records ids, for destinations whose route does not say. Defaults to
         * {@link DuplicateMarking#ON_RECEIVE}.
         */
        public Builder duplicateMarking(DuplicateMarking marking) {
            this.duplicateMarking = Objects.requireNonNull(marking, "marking");
            return this;
        }

        /**
         * How long message ids are remembered where no age window applies (age check off globally or on
         * a route). Should cover how late a message can legitimately arrive, e.g. the topic retention.
         * Defaults to 7 days.
         */
        public Builder duplicateRetention(Duration retention) {
            if (retention == null || retention.isNegative() || retention.isZero()) {
                throw new IllegalArgumentException("duplicateRetention must be positive");
            }
            this.duplicateRetention = retention;
            return this;
        }

        /**
         * Per-destination partner keys, sender allow-lists and switches, for applications that talk to
         * several partners. Destinations without a route use the defaults. Defaults to no routes.
         */
        public Builder routes(Routes routes) {
            this.routes = Objects.requireNonNull(routes, "routes");
            return this;
        }

        /**
         * Messages are bound to their recipient: outbound ones carry a signed {@code rjkt} (thumbprint of the
         * recipient's encryption key) and, for Kafka and JMS, {@code dst} (topic or queue). Inbound, a
         * mismatch is always rejected with reason {@code MISDIRECTED}. With this on (the default), a message
         * without them is rejected too; turn it off only while partners on older versions still send.
         */
        public Builder requireBinding(boolean require) {
            this.requireBinding = require;
            return this;
        }

        /**
         * Deny by default for multi-partner setups. When on, a message received on a destination that
         * matches no route, or on a route without an {@code acceptFrom} list, is rejected with
         * {@code SENDER_NOT_ALLOWED}; use {@code acceptFrom("**")} to accept every registered partner on a
         * route. Defaults to on as soon as any route has an {@code acceptFrom} list (you are allow-listing
         * senders, so everything not allow-listed is denied), and off otherwise (single partner, or routes
         * used only for keys and replay settings).
         * Direct {@code unprotect(jose)} calls without a destination are not affected.
         */
        public Builder strictRoutes(boolean strict) {
            this.strictRoutes = strict;
            return this;
        }

        /**
         * Whether Kafka topics and JMS destinations are bound ({@code dst}). Turn off when names differ
         * between sender and receiver, e.g. MirrorMaker topic prefixes or MQ remote queue definitions.
         * Default on.
         */
        public Builder bindDestination(boolean bind) {
            this.bindDestination = bind;
            return this;
        }

        /** Clock for timestamps. Mainly for tests. */
        public Builder clock(Clock clock) {
            this.clock = Objects.requireNonNull(clock, "clock");
            return this;
        }

        public PayloadProtector build() {
            if (replayCache == null && Boolean.TRUE.equals(detectDuplicates)) {
                throw new IllegalStateException("detectDuplicates needs a replayCache");
            }
            boolean deferred = duplicateMarking == DuplicateMarking.AFTER_PROCESSING
                    || routes.routes().stream().anyMatch(r -> r.duplicateMarkingOverride() == DuplicateMarking.AFTER_PROCESSING);
            if (deferred && replayCache != null && !replayCache.supportsLookup()) {
                throw new IllegalStateException("DuplicateMarking.AFTER_PROCESSING needs a ReplayCache that supports isSeen; "
                        + replayCache.getClass().getName() + " does not");
            }
            if (replayCache == null) {
                for (io.mle.core.route.Route r : routes.routes()) {
                    if (Boolean.TRUE.equals(r.detectDuplicatesOverride())) {
                        throw new IllegalStateException(r + " turns duplicate detection on, but no replayCache is set");
                    }
                }
            }
            Objects.requireNonNull(keyProvider, "keyProvider is required");
            return new JosePayloadProtector(this);
        }
    }
}

final class JoseShape {
    static final Pattern COMPACT =
            Pattern.compile("[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*\\.[A-Za-z0-9_-]*(\\.[A-Za-z0-9_-]*\\.[A-Za-z0-9_-]*)?");

    private JoseShape() {
    }
}

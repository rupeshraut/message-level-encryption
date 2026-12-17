package io.mle.core.route;

import io.mle.core.DuplicateMarking;
import io.mle.core.InboundPolicy;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Per-destination settings: which partner key outbound payloads are encrypted to, which partner
 * signing keys are accepted inbound, and optional per-destination switches. Immutable; the
 * {@code with...}-style methods return a copy.
 *
 * <pre>{@code
 * Route.kafkaTopic("payments.request").encryptTo("payments-enc-2026q4");
 * Route.kafkaTopic("payments.response").acceptFrom("payments-sig-*");
 * Route.url("https://cards.partner.com/**").encryptTo("cards-enc-2026q4").acceptFrom("cards-sig-*");
 * }</pre>
 *
 * Patterns: {@code **} matches anything, {@code *} anything except {@code /}.
 */
public final class Route {

    private final Destination.Kind kind;
    private final String pattern;
    private final Pattern regex;
    private final String encryptTo;
    private final List<String> acceptFrom;
    private final List<Pattern> acceptRegex;
    private final boolean enabled;
    private final InboundPolicy inboundPolicy;
    private final Duration maxMessageAge;
    private final Boolean detectDuplicates;
    private final DuplicateMarking duplicateMarking;
    private Boolean bindDestination;

    private Route(Destination.Kind kind, String pattern, String encryptTo, List<String> acceptFrom, boolean enabled,
                  InboundPolicy inboundPolicy, Duration maxMessageAge, Boolean detectDuplicates,
                  DuplicateMarking duplicateMarking) {
        this.kind = Objects.requireNonNull(kind, "kind");
        this.pattern = Objects.requireNonNull(pattern, "pattern");
        this.regex = Glob.compile(pattern);
        this.encryptTo = encryptTo == null || encryptTo.isBlank() ? null : encryptTo.trim();
        this.acceptFrom = List.copyOf(acceptFrom);
        this.acceptRegex = this.acceptFrom.stream().map(Glob::compile).toList();
        this.enabled = enabled;
        this.inboundPolicy = inboundPolicy;
        if (maxMessageAge != null && maxMessageAge.isNegative()) {
            throw new IllegalArgumentException("maxMessageAge must not be negative");
        }
        this.maxMessageAge = maxMessageAge;
        this.detectDuplicates = detectDuplicates;
        this.duplicateMarking = duplicateMarking;
    }

    public static Route of(Destination.Kind kind, String pattern) {
        return new Route(kind, pattern, null, List.of(), true, null, null, null, null);
    }

    public static Route kafkaTopic(String pattern) {
        return of(Destination.Kind.KAFKA_TOPIC, pattern);
    }

    public static Route jmsQueue(String pattern) {
        return of(Destination.Kind.JMS_QUEUE, pattern);
    }

    public static Route jmsTopic(String pattern) {
        return of(Destination.Kind.JMS_TOPIC, pattern);
    }

    /** Client side: URL pattern, e.g. {@code https://cards.partner.com/**}. Matched without query string. */
    public static Route url(String pattern) {
        return of(Destination.Kind.HTTP_URL, pattern);
    }

    /** Server side: request path pattern, e.g. {@code /payments/**}. */
    public static Route path(String pattern) {
        return of(Destination.Kind.HTTP_PATH, pattern);
    }

    /** kid of the partner's public encryption key that outbound payloads on this route are encrypted to. */
    public Route encryptTo(String kid) {
        return carry(new Route(kind, pattern, kid, acceptFrom, enabled, inboundPolicy, maxMessageAge, detectDuplicates, duplicateMarking));
    }

    /**
     * Signing key ids (patterns such as {@code payments-sig-*}) whose messages are accepted on this
     * route. Empty (the default) accepts any key in the peer registry. When set, unsigned
     * (encrypt-only) messages are rejected, since their sender cannot be identified.
     */
    public Route acceptFrom(String... kidPatterns) {
        return acceptFrom(Arrays.asList(kidPatterns));
    }

    public Route acceptFrom(List<String> kidPatterns) {
        return carry(new Route(kind, pattern, encryptTo, kidPatterns, enabled, inboundPolicy, maxMessageAge, detectDuplicates, duplicateMarking));
    }

    /**
     * Per-route switch, on top of the global one. When false, outbound payloads go out in clear.
     * Inbound is unchanged: protected payloads are verified and clear ones are rejected unless the
     * route's (or the global) inbound policy is OPTIONAL.
     */
    public Route enabled(boolean enabled) {
        return carry(new Route(kind, pattern, encryptTo, acceptFrom, enabled, inboundPolicy, maxMessageAge, detectDuplicates, duplicateMarking));
    }

    /** Overrides the protector's inbound policy for this route. {@code null} keeps the global one. */
    public Route inboundPolicy(InboundPolicy policy) {
        return carry(new Route(kind, pattern, encryptTo, acceptFrom, enabled, policy, maxMessageAge, detectDuplicates, duplicateMarking));
    }

    /**
     * Overrides the protector's message age window (replay protection, part 1) on this route.
     * Kafka and MQ messages can legitimately be read late (consumer lag, offset resets, DLT
     * reprocessing), so give those routes a window as long as the topic retention, or
     * {@link Duration#ZERO} to turn the age check off there. {@code null} keeps the global window.
     */
    public Route maxMessageAge(Duration maxAge) {
        return carry(new Route(kind, pattern, encryptTo, acceptFrom, enabled, inboundPolicy, maxAge, detectDuplicates, duplicateMarking));
    }

    /**
     * Turns the {@code jti} duplicate check (replay protection, part 2) on or off for this route,
     * whatever the global setting. Needs a ReplayCache on the protector. {@code null} keeps the global
     * setting. Note: a message redelivered by the broker (a consumer crash before the offset commit or
     * the acknowledge) carries the same {@code jti} and is rejected as {@code REPLAYED}.
     */
    public Route detectDuplicates(Boolean detect) {
        return carry(new Route(kind, pattern, encryptTo, acceptFrom, enabled, inboundPolicy, maxMessageAge, detect, duplicateMarking));
    }

    /**
     * When the duplicate check records ids on this route. {@link DuplicateMarking#AFTER_PROCESSING}
     * suits Kafka and MQ: the id is recorded only once the listener succeeded, so a redelivery after a
     * crash is accepted. {@code null} keeps the protector's setting (ON_RECEIVE by default).
     */
    public Route duplicateMarking(DuplicateMarking marking) {
        return carry(new Route(kind, pattern, encryptTo, acceptFrom, enabled, inboundPolicy, maxMessageAge, detectDuplicates, marking));
    }

    /**
     * Overrides the protector's destination binding ({@code dst}) for messages received here. Set false
     * for queues that receive messages sent elsewhere, such as an IBM MQ backout queue or a dead-letter
     * topic with a custom name. {@code null} keeps the protector's setting.
     */
    public Route bindDestination(Boolean bind) {
        Route copy = new Route(kind, pattern, encryptTo, acceptFrom, enabled, inboundPolicy, maxMessageAge, detectDuplicates, duplicateMarking);
        copy.bindDestination = bind;
        return copy;
    }

    private Route carry(Route copy) {
        copy.bindDestination = bindDestination;
        return copy;
    }

    /** Destination binding override, or {@code null}. */
    public Boolean bindDestinationOverride() {
        return bindDestination;
    }

    public boolean matches(Destination destination) {
        return destination.kind() == kind && regex.matcher(destination.name()).matches();
    }

    /** Whether a message signed with {@code signerKeyId} may arrive on this route. */
    public boolean accepts(String signerKeyId) {
        if (acceptRegex.isEmpty()) {
            return true;
        }
        if (signerKeyId == null) {
            return false;
        }
        for (Pattern p : acceptRegex) {
            if (p.matcher(signerKeyId).matches()) {
                return true;
            }
        }
        return false;
    }

    public Destination.Kind kind() {
        return kind;
    }

    public String pattern() {
        return pattern;
    }

    /** Partner encryption kid, or {@code null} to use the default ({@code encryptionKeyId}). */
    public String encryptToKeyId() {
        return encryptTo;
    }

    public List<String> acceptFromPatterns() {
        return acceptFrom;
    }

    public boolean isEnabled() {
        return enabled;
    }

    /** Inbound policy override, or {@code null}. */
    public InboundPolicy inboundPolicyOverride() {
        return inboundPolicy;
    }

    /** Age window override ({@link Duration#ZERO} = no age check), or {@code null}. */
    public Duration maxMessageAgeOverride() {
        return maxMessageAge;
    }

    /** Duplicate marking override, or {@code null}. */
    public DuplicateMarking duplicateMarkingOverride() {
        return duplicateMarking;
    }

    /** Duplicate check override, or {@code null}. */
    public Boolean detectDuplicatesOverride() {
        return detectDuplicates;
    }

    @Override
    public String toString() {
        return "Route[" + kind + " " + pattern + (encryptTo != null ? " -> " + encryptTo : "")
                + (acceptFrom.isEmpty() ? "" : " accept " + acceptFrom) + (enabled ? "" : " disabled")
                + (inboundPolicy != null ? " inbound " + inboundPolicy : "")
                + (maxMessageAge != null ? " max-age " + maxMessageAge : "")
                + (detectDuplicates != null ? " duplicates " + detectDuplicates : "")
                + (duplicateMarking != null ? " marking " + duplicateMarking : "")
                + (bindDestination != null ? " bind-destination " + bindDestination : "") + "]";
    }
}

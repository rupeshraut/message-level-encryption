package io.mle.core.route;

import io.mle.core.InboundPolicy;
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

    private Route(Destination.Kind kind, String pattern, String encryptTo, List<String> acceptFrom, boolean enabled,
                  InboundPolicy inboundPolicy) {
        this.kind = Objects.requireNonNull(kind, "kind");
        this.pattern = Objects.requireNonNull(pattern, "pattern");
        this.regex = Glob.compile(pattern);
        this.encryptTo = encryptTo == null || encryptTo.isBlank() ? null : encryptTo.trim();
        this.acceptFrom = List.copyOf(acceptFrom);
        this.acceptRegex = this.acceptFrom.stream().map(Glob::compile).toList();
        this.enabled = enabled;
        this.inboundPolicy = inboundPolicy;
    }

    public static Route of(Destination.Kind kind, String pattern) {
        return new Route(kind, pattern, null, List.of(), true, null);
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
        return new Route(kind, pattern, kid, acceptFrom, enabled, inboundPolicy);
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
        return new Route(kind, pattern, encryptTo, kidPatterns, enabled, inboundPolicy);
    }

    /**
     * Per-route switch, on top of the global one. When false, outbound payloads go out in clear and
     * clear inbound payloads are accepted; protected inbound payloads are still decrypted.
     */
    public Route enabled(boolean enabled) {
        return new Route(kind, pattern, encryptTo, acceptFrom, enabled, inboundPolicy);
    }

    /** Overrides the protector's inbound policy for this route. {@code null} keeps the global one. */
    public Route inboundPolicy(InboundPolicy policy) {
        return new Route(kind, pattern, encryptTo, acceptFrom, enabled, policy);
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

    @Override
    public String toString() {
        return "Route[" + kind + " " + pattern + (encryptTo != null ? " -> " + encryptTo : "")
                + (acceptFrom.isEmpty() ? "" : " accept " + acceptFrom) + (enabled ? "" : " disabled")
                + (inboundPolicy != null ? " inbound " + inboundPolicy : "") + "]";
    }
}

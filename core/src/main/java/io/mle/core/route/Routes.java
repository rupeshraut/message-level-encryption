package io.mle.core.route;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * Ordered route table plus the rules for picking the key a reply is encrypted to. The first route
 * whose pattern matches a {@link Destination} wins. Destinations without a route use the defaults
 * (the configured {@code encryptionKeyId}, any trusted sender, the global switches), which keeps
 * single-partner setups working unchanged.
 *
 * <p>Resolution results are cached per destination, so after the first message a lookup is a
 * hash map get. The cache is bounded (URLs with ids in the path could otherwise grow it forever);
 * past the bound, lookups are still correct, only uncached.
 *
 * <p><b>Reply keys.</b> A server answering a request (REST response) encrypts to the requester, found
 * from the kid that signed the request:
 * <ol>
 *   <li>an explicit {@link Builder#replyKey(String, String) replyKey} mapping whose pattern matches the signer kid;</li>
 *   <li>otherwise, when {@link Builder#deriveReplyKeys(boolean) deriveReplyKeys} is on (default), the signer kid
 *       with {@code -sig-} replaced by {@code -enc-} ({@code payments-sig-2026q4} becomes
 *       {@code payments-enc-2026q4}, the mle-keytool naming), if that key is in the peer registry;</li>
 *   <li>otherwise the route's {@code encryptTo}, then the default encryption key.</li>
 * </ol>
 */
public final class Routes {

    private static final int CACHE_LIMIT = 10_000;
    private static final Routes NONE = builder().build();

    private final List<Route> routes;
    private final List<Map.Entry<Pattern, String>> replyKeys;
    private final List<Map.Entry<String, String>> replyKeySpecs;
    private final boolean deriveReplyKeys;
    private final ConcurrentHashMap<Destination, Optional<Route>> cache = new ConcurrentHashMap<>();

    private Routes(Builder b) {
        this.routes = List.copyOf(b.routes);
        this.replyKeySpecs = List.copyOf(b.replyKeys);
        this.replyKeys = b.replyKeys.stream()
                .map(e -> Map.entry(Glob.compile(e.getKey()), e.getValue()))
                .toList();
        this.deriveReplyKeys = b.deriveReplyKeys;
    }

    /** No routes: every destination uses the defaults. */
    public static Routes none() {
        return NONE;
    }

    public static Builder builder() {
        return new Builder();
    }

    /** The first route matching {@code destination}, or empty when the defaults apply. */
    public Optional<Route> resolve(Destination destination) {
        if (destination == null || routes.isEmpty()) {
            return Optional.empty();
        }
        Optional<Route> hit = cache.get(destination);
        if (hit != null) {
            return hit;
        }
        Optional<Route> found = Optional.empty();
        for (Route r : routes) {
            if (r.matches(destination)) {
                found = Optional.of(r);
                break;
            }
        }
        if (cache.size() < CACHE_LIMIT) {
            cache.put(destination, found);
        }
        return found;
    }

    /** Explicitly configured reply key for a signer kid, or {@code null}. */
    public String explicitReplyKey(String signerKeyId) {
        if (signerKeyId == null) {
            return null;
        }
        for (Map.Entry<Pattern, String> e : replyKeys) {
            if (e.getKey().matcher(signerKeyId).matches()) {
                return e.getValue();
            }
        }
        return null;
    }

    /** Reply key derived by naming convention ({@code -sig-} to {@code -enc-}), or {@code null}. */
    public String derivedReplyKey(String signerKeyId) {
        if (!deriveReplyKeys || signerKeyId == null) {
            return null;
        }
        int i = signerKeyId.lastIndexOf("-sig-");
        if (i < 0) {
            return signerKeyId.endsWith("-sig") ? signerKeyId.substring(0, signerKeyId.length() - 4) + "-enc" : null;
        }
        return signerKeyId.substring(0, i) + "-enc-" + signerKeyId.substring(i + 5);
    }

    public List<Route> routes() {
        return routes;
    }

    public boolean isEmpty() {
        return routes.isEmpty() && replyKeys.isEmpty();
    }

    @Override
    public String toString() {
        return "Routes" + routes + (replyKeySpecs.isEmpty() ? "" : " replyKeys" + replyKeySpecs)
                + (deriveReplyKeys ? "" : " (no derived reply keys)");
    }

    public static final class Builder {
        private final List<Route> routes = new ArrayList<>();
        private final List<Map.Entry<String, String>> replyKeys = new ArrayList<>();
        private boolean deriveReplyKeys = true;

        private Builder() {
        }

        /** Adds a route. Order matters: the first match wins, so put specific patterns first. */
        public Builder route(Route route) {
            routes.add(Objects.requireNonNull(route, "route"));
            return this;
        }

        public Builder routes(List<Route> routes) {
            routes.forEach(this::route);
            return this;
        }

        /** Replies to requests signed by a kid matching {@code signerKidPattern} are encrypted to {@code encryptToKid}. */
        public Builder replyKey(String signerKidPattern, String encryptToKid) {
            replyKeys.add(Map.entry(Objects.requireNonNull(signerKidPattern), Objects.requireNonNull(encryptToKid)));
            return this;
        }

        /** Derive the reply key from the signer kid by replacing {@code -sig-} with {@code -enc-}. Default true. */
        public Builder deriveReplyKeys(boolean derive) {
            this.deriveReplyKeys = derive;
            return this;
        }

        public Routes build() {
            return new Routes(this);
        }
    }
}

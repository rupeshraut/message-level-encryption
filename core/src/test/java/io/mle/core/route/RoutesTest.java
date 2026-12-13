package io.mle.core.route;

import static org.assertj.core.api.Assertions.assertThat;

import io.mle.core.InboundPolicy;
import java.net.URI;
import org.junit.jupiter.api.Test;

class RoutesTest {

    private final Routes routes = Routes.builder()
            .route(Route.kafkaTopic("payments.request").encryptTo("payments-enc-1"))
            .route(Route.kafkaTopic("ledger.*").encryptTo("ledger-enc-1"))
            .route(Route.kafkaTopic("**").inboundPolicy(InboundPolicy.OPTIONAL))
            .route(Route.url("https://cards.partner.com/**").encryptTo("cards-enc-1"))
            .route(Route.url("https://api.example.com/v1/*/status").encryptTo("status-enc-1"))
            .route(Route.jmsQueue("SETTLE.REQ").encryptTo("settle-enc-1"))
            .route(Route.path("/payments/**").acceptFrom("payments-sig-*"))
            .replyKey("legacy-signer", "legacy-enc")
            .build();

    @Test
    void firstMatchWinsAndKindsAreSeparate() {
        assertThat(kid(Destination.kafkaTopic("payments.request"))).isEqualTo("payments-enc-1");
        assertThat(kid(Destination.kafkaTopic("ledger.request.v2"))).isEqualTo("ledger-enc-1");
        assertThat(routes.resolve(Destination.kafkaTopic("other")).orElseThrow().inboundPolicyOverride())
                .isEqualTo(InboundPolicy.OPTIONAL);
        assertThat(routes.resolve(Destination.jmsQueue("payments.request"))).isEmpty();
        assertThat(kid(Destination.jmsQueue("SETTLE.REQ"))).isEqualTo("settle-enc-1");
        assertThat(routes.resolve(Destination.jmsTopic("SETTLE.REQ"))).isEmpty();
    }

    @Test
    void urlsAreNormalizedAndSingleStarStopsAtSlash() {
        assertThat(kid(Destination.url(URI.create("HTTPS://Cards.Partner.com:443/a/b?x=1#f")))).isEqualTo("cards-enc-1");
        assertThat(Destination.url("http://h:8080/p?q").name()).isEqualTo("http://h:8080/p");
        assertThat(kid(Destination.url("https://api.example.com/v1/42/status"))).isEqualTo("status-enc-1");
        assertThat(routes.resolve(Destination.url("https://api.example.com/v1/42/x/status"))).isEmpty();
        assertThat(routes.resolve(Destination.url("https://cards.partner.com.evil.io/a"))).isEmpty();
    }

    @Test
    void allowListMatchesSignerPatterns() {
        Route r = routes.resolve(Destination.httpPath("/payments/42")).orElseThrow();
        assertThat(r.accepts("payments-sig-2026q4")).isTrue();
        assertThat(r.accepts("ledger-sig-2026q4")).isFalse();
        assertThat(r.accepts(null)).isFalse();
        assertThat(Route.path("/**").accepts(null)).isTrue();
    }

    @Test
    void resolutionIsCached() {
        Destination d = Destination.kafkaTopic("ledger.x");
        assertThat(routes.resolve(d)).isSameAs(routes.resolve(Destination.kafkaTopic("ledger.x")));
    }

    @Test
    void replyKeys() {
        assertThat(routes.explicitReplyKey("legacy-signer")).isEqualTo("legacy-enc");
        assertThat(routes.explicitReplyKey("payments-sig-1")).isNull();
        assertThat(routes.derivedReplyKey("payments-sig-2026q4")).isEqualTo("payments-enc-2026q4");
        assertThat(routes.derivedReplyKey("bob-sig")).isEqualTo("bob-enc");
        assertThat(routes.derivedReplyKey("whatever")).isNull();
        assertThat(Routes.builder().deriveReplyKeys(false).build().derivedReplyKey("a-sig-1")).isNull();
    }

    private String kid(Destination d) {
        return routes.resolve(d).orElseThrow().encryptToKeyId();
    }
}

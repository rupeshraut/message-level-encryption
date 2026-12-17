package io.mle.rest;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.JWEObject;
import io.mle.core.PayloadProtector;
import io.mle.core.key.KeyProvider;
import io.mle.core.key.KeyProviders;
import io.mle.core.route.Destination;
import io.mle.core.route.Route;
import io.mle.core.route.Routes;
import io.mle.rest.jdk.MleHttpClientSupport;
import io.mle.rest.servlet.MleServletFilter;
import io.mle.rest.spring.MleClientHttpRequestInterceptor;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.Flow;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.client.ClientHttpRequestFactory;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.mock.http.client.MockClientHttpRequest;
import org.springframework.mock.http.client.MockClientHttpResponse;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.client.RestClient;

/** A hub calling two partner APIs (client side) and serving two partners (server side). */
class MultiPartnerRestTest {

    static final Map<String, KeyProvider> NET = KeyProviders.generateTestNetwork("hub", "cards", "ledger");
    static final MleRestSettings SETTINGS = MleRestSettings.defaults();

    final PayloadProtector hub = PayloadProtector.builder().keyProvider(NET.get("hub")).routes(Routes.builder()
            .route(Route.url("https://cards.partner.com/**").encryptTo("cards-enc-t1").acceptFrom("cards-sig-*"))
            .route(Route.url("https://ledger.partner.com/**").encryptTo("ledger-enc-t1").acceptFrom("ledger-sig-*"))
            .route(Route.path("/cards/**").acceptFrom("cards-sig-*"))
            .route(Route.path("/ledger/**").acceptFrom("ledger-sig-*"))
            .build()).build();
    final PayloadProtector cards = PayloadProtector.builder().keyProvider(NET.get("cards")).build();
    final PayloadProtector ledger = PayloadProtector.builder().keyProvider(NET.get("ledger")).build();

    final AtomicReference<String> wireKid = new AtomicReference<>();

    final HttpServlet echo = new HttpServlet() {
        @Override protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
            res.setContentType("application/json");
            res.getWriter().write("{\"echo\":" + new String(req.getInputStream().readAllBytes(), StandardCharsets.UTF_8) + "}");
        }
    };

    /** Routes each client request by host to that partner's filter, as if it were the partner's server. */
    final ClientHttpRequestFactory partners = (uri, method) -> new MockClientHttpRequest(method, uri) {
        @Override protected ClientHttpResponse executeInternal() throws IOException {
            PayloadProtector server = uri.getHost().startsWith("cards") ? cards : ledger;
            MockHttpServletRequest sreq = new MockHttpServletRequest(method.name(), uri.getPath());
            sreq.setServletPath(uri.getPath());
            getHeaders().forEach((k, v) -> v.forEach(val -> sreq.addHeader(k, val)));
            sreq.setContentType("application/json");
            sreq.setContent(getBodyAsBytes());
            wireKid.set(kidOf(getBodyAsBytes()));
            MockHttpServletResponse sres = new MockHttpServletResponse();
            try {
                new MleServletFilter(server, SETTINGS).doFilter(sreq, sres, new MockFilterChain(echo));
            } catch (Exception e) {
                throw new IOException(e);
            }
            return new MockClientHttpResponse(sres.getContentAsByteArray(), HttpStatus.valueOf(sres.getStatus()));
        }
    };

    @Test
    void clientEncryptsToThePartnerOfEachUrl() {
        RestClient client = RestClient.builder().requestFactory(partners)
                .requestInterceptor(new MleClientHttpRequestInterceptor(hub, SETTINGS)).build();

        String a = client.post().uri("https://cards.partner.com/v1/charge?x=1").body("{\"n\":1}").retrieve().body(String.class);
        assertThat(wireKid.get()).isEqualTo("cards-enc-t1");
        assertThat(a).isEqualTo("{\"echo\":{\"n\":1}}");

        String b = client.post().uri("https://ledger.partner.com/entries").body("{\"n\":2}").retrieve().body(String.class);
        assertThat(wireKid.get()).isEqualTo("ledger-enc-t1");
        assertThat(b).isEqualTo("{\"echo\":{\"n\":2}}");
    }

    @Test
    void serverRepliesToTheCallerAndEnforcesThePathAllowList() throws Exception {
        MleServletFilter filter = new MleServletFilter(hub, SETTINGS);

        MockHttpServletResponse fromLedger = call(filter, "/ledger/entries", ledger);
        assertThat(fromLedger.getStatus()).isEqualTo(200);
        assertThat(kidOf(fromLedger.getContentAsByteArray())).isEqualTo("ledger-enc-t1");
        assertThat(ledger.unprotect(SETTINGS.envelope().unwrap(fromLedger.getContentAsByteArray()).orElseThrow()))
                .isEqualTo("{\"echo\":{\"q\":1}}".getBytes(StandardCharsets.UTF_8));

        MockHttpServletResponse fromCards = call(filter, "/cards/charge", cards);
        assertThat(kidOf(fromCards.getContentAsByteArray())).isEqualTo("cards-enc-t1");

        assertThat(call(filter, "/cards/charge", ledger).getStatus()).isEqualTo(403);
        assertThat(call(filter, "/unrouted", ledger).getStatus()).isEqualTo(403); // deny by default
    }

    @Test
    void jdkHttpClientHelperUsesTheRouteOfTheUri() throws Exception {
        MleHttpClientSupport mle = new MleHttpClientSupport(hub, SETTINGS);
        URI uri = URI.create("https://ledger.partner.com/entries");
        HttpRequest.BodyPublisher body = mle.body(uri, HttpRequest.newBuilder(uri), "{}".getBytes(StandardCharsets.UTF_8));
        assertThat(kidOf(drain(body))).isEqualTo("ledger-enc-t1");
        assertThat(hub.isEnabled(Destination.url(uri))).isTrue();
    }

    private static MockHttpServletResponse call(MleServletFilter filter, String path, PayloadProtector caller) throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", path);
        req.setServletPath(path);
        req.setContentType("application/json");
        req.setContent(SETTINGS.envelope().wrap(caller.protect("{\"q\":1}".getBytes(StandardCharsets.UTF_8))));
        MockHttpServletResponse res = new MockHttpServletResponse();
        filter.doFilter(req, res, new MockFilterChain(new MultiPartnerRestTest().echo));
        return res;
    }

    private static String kidOf(byte[] envelope) {
        try {
            return JWEObject.parse(SETTINGS.envelope().unwrap(envelope).orElseThrow()).getHeader().getKeyID();
        } catch (java.text.ParseException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] drain(HttpRequest.BodyPublisher publisher) throws Exception {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        java.util.concurrent.CompletableFuture<Void> done = new java.util.concurrent.CompletableFuture<>();
        publisher.subscribe(new Flow.Subscriber<>() {
            @Override public void onSubscribe(Flow.Subscription s) { s.request(Long.MAX_VALUE); }
            @Override public void onNext(java.nio.ByteBuffer b) { byte[] a = new byte[b.remaining()]; b.get(a); out.writeBytes(a); }
            @Override public void onError(Throwable t) { done.completeExceptionally(t); }
            @Override public void onComplete() { done.complete(null); }
        });
        done.get();
        return out.toByteArray();
    }
}

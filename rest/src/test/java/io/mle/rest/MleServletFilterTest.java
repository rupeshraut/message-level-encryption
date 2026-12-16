package io.mle.rest;

import io.mle.core.InboundPolicy;
import io.mle.rest.servlet.MleServletFilter;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

class MleServletFilterTest {

    private final TestProtectors keys = new TestProtectors(InboundPolicy.REQUIRED);
    private final AtomicReference<String> seenBody = new AtomicReference<>();
    private final AtomicReference<String> seenType = new AtomicReference<>();

    /** Records what the application sees and answers with JSON. */
    private final HttpServlet app = new HttpServlet() {
        @Override protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
            seenBody.set(new String(req.getInputStream().readAllBytes(), StandardCharsets.UTF_8));
            seenType.set(req.getContentType());
            res.setContentType("application/json");
            res.getWriter().write("{\"reply\":\"hello\"}");
        }
    };

    private MockHttpServletResponse run(MleServletFilter filter, MockHttpServletRequest req) throws Exception {
        MockHttpServletResponse res = new MockHttpServletResponse();
        if (req.getServletPath().isEmpty()) {
            req.setServletPath(req.getRequestURI()); // what a container sets for a DispatcherServlet on "/"
        }
        filter.doFilter(req, res, new MockFilterChain(app));
        return res;
    }

    private MockHttpServletRequest protectedRequest(String json) {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/payments");
        req.setContentType("application/json");
        req.setContent(MleRestSettings.defaults().envelope().wrap(keys.client.protect(json.getBytes(StandardCharsets.UTF_8))));
        return req;
    }

    private static String unwrap(MockHttpServletResponse res) {
        return MleRestSettings.defaults().envelope().unwrap(res.getContentAsByteArray()).orElseThrow();
    }

    @Test
    void decryptsRequestAndProtectsResponse() throws Exception {
        var res = run(new MleServletFilter(keys.server, MleRestSettings.defaults()), protectedRequest("{\"amount\":10}"));

        assertThat(res.getStatus()).isEqualTo(200);
        assertThat(seenBody.get()).isEqualTo("{\"amount\":10}");
        assertThat(seenType.get()).isEqualTo("application/json");
        assertThat(res.getContentType()).isEqualTo("application/json");
        assertThat(res.getContentAsString()).startsWith("{\"encData\":\"eyJ").doesNotContain("hello");
        assertThat(new String(keys.client.unprotect(unwrap(res)), StandardCharsets.UTF_8))
                .isEqualTo("{\"reply\":\"hello\"}");
    }

    @Test
    void rejectsPlainBodyWhenPolicyRequired() throws Exception {
        var req = new MockHttpServletRequest("POST", "/payments");
        req.setContentType("application/json");
        req.setContent("{}".getBytes());
        var res = run(new MleServletFilter(keys.server, MleRestSettings.defaults()), req);
        assertThat(res.getStatus()).isEqualTo(400);
        assertThat(seenBody.get()).isNull();
    }

    @Test
    void passesPlainBodyWhenPolicyOptional() throws Exception {
        var optional = new TestProtectors(InboundPolicy.OPTIONAL);
        var req = new MockHttpServletRequest("POST", "/payments");
        req.setContentType("application/json");
        req.setContent("{}".getBytes());
        var res = run(new MleServletFilter(optional.server, MleRestSettings.defaults()), req);
        assertThat(res.getStatus()).isEqualTo(200);
        assertThat(seenBody.get()).isEqualTo("{}");
        assertThat(res.getContentType()).isEqualTo("application/json");
    }

    @Test
    void getWithAcceptHeaderGetsProtectedResponse() throws Exception {
        var req = new MockHttpServletRequest("GET", "/payments/1");
        req.addHeader("X-MLE-Accept", "jose");
        var res = run(new MleServletFilter(keys.server, MleRestSettings.defaults()), req);
        assertThat(res.getContentType()).isEqualTo("application/json");
        assertThat(keys.client.unprotect(unwrap(res))).isNotEmpty();
    }

    @Test
    void tamperedBodyGets400() throws Exception {
        var req = protectedRequest("{}");
        String body = new String(req.getContentAsByteArray(), StandardCharsets.US_ASCII);
        req.setContent(body.replaceFirst("[A-Za-z0-9_-]{4}\"}$", "AAAA\"}").getBytes());
        var res = run(new MleServletFilter(keys.server, MleRestSettings.defaults()), req);
        assertThat(res.getStatus()).isEqualTo(400);
        assertThat(seenBody.get()).isNull();
    }

    @Test
    void wrongKeyGets400() throws Exception {
        var other = new TestProtectors(InboundPolicy.REQUIRED);
        var req = new MockHttpServletRequest("POST", "/payments");
        req.setContentType("application/json");
        req.setContent(MleRestSettings.defaults().envelope().wrap(other.client.protect("{}".getBytes())));
        var res = run(new MleServletFilter(keys.server, MleRestSettings.defaults()), req);
        assertThat(res.getStatus()).isEqualTo(400);
    }

    @Test
    void coreSwitchOffStillRejectsClearBodiesUnderRequired() throws Exception {
        keys.enabled.set(false);
        var req = new MockHttpServletRequest("POST", "/payments");
        req.setContentType("application/json");
        req.setContent("{}".getBytes());
        var res = run(new MleServletFilter(keys.server, MleRestSettings.defaults()), req);
        assertThat(res.getStatus()).isEqualTo(400);
    }

    @Test
    void restSwitchOffStillRejectsClearBodiesUnderRequired() throws Exception {
        var req = new MockHttpServletRequest("POST", "/payments");
        req.setContentType("application/json");
        req.setContent("{}".getBytes());
        var res = run(new MleServletFilter(keys.server, MleRestSettings.builder().enabled(false).build()), req);
        assertThat(res.getStatus()).isEqualTo(400);
    }

    @Test
    void switchOffWithOptionalPolicyPassesClearAndAnswersInClear() throws Exception {
        TestProtectors optional = new TestProtectors(InboundPolicy.OPTIONAL);
        optional.enabled.set(false);
        var req = new MockHttpServletRequest("POST", "/payments");
        req.setContentType("application/json");
        req.setContent("{}".getBytes());
        var res = run(new MleServletFilter(optional.server, MleRestSettings.defaults()), req);
        assertThat(res.getStatus()).isEqualTo(200);
        assertThat(res.getContentAsString()).doesNotContain("encData");
    }

    @Test
    void protectedRequestIsStillVerifiedWhenSwitchedOff() throws Exception {
        MockHttpServletRequest req = protectedRequest("{\"amount\":5}");
        keys.enabled.set(false);
        var res = run(new MleServletFilter(keys.server, MleRestSettings.defaults()), req);
        assertThat(res.getStatus()).isEqualTo(200);
        assertThat(res.getContentAsString()).doesNotContain("encData");
    }

    @Test
    void excludedPathPassesThrough() throws Exception {
        var req = new MockHttpServletRequest("POST", "/actuator/health");
        req.setContentType("application/json");
        req.setContent("{}".getBytes());
        var settings = MleRestSettings.builder().excludedPaths(List.of("/actuator/**")).build();
        var res = run(new MleServletFilter(keys.server, settings), req);
        assertThat(res.getStatus()).isEqualTo(200);
    }

    @Test
    void customEnvelopeField() throws Exception {
        var settings = MleRestSettings.builder().envelopeField("payload").build();
        var req = new MockHttpServletRequest("POST", "/payments");
        req.setContentType("application/json");
        req.setContent(settings.envelope().wrap(keys.client.protect("{\"a\":1}".getBytes())));
        var res = run(new MleServletFilter(keys.server, settings), req);
        assertThat(seenBody.get()).isEqualTo("{\"a\":1}");
        assertThat(res.getContentAsString()).startsWith("{\"payload\":\"");
    }

    @Test
    void envelopeParsing() {
        var env = new JsonEnvelope("encData");
        assertThat(env.unwrap(" { \"encData\" : \"eyJa.b.c.d.e\" } ".getBytes())).contains("eyJa.b.c.d.e");
        assertThat(env.unwrap("{\"encData\":\"x\",\"other\":1}".getBytes())).isEmpty();
        assertThat(env.unwrap("{\"amount\":10}".getBytes())).isEmpty();
    }
}

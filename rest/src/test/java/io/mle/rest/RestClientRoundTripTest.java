package io.mle.rest;

import io.mle.core.InboundPolicy;
import io.mle.rest.servlet.MleServletFilter;
import io.mle.rest.spring.MleClientHttpRequestInterceptor;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.client.ClientHttpRequest;
import org.springframework.http.client.ClientHttpRequestFactory;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.mock.http.client.MockClientHttpRequest;
import org.springframework.mock.http.client.MockClientHttpResponse;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestTemplate;

import java.io.IOException;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Spring client interceptor talking to the servlet filter, with the HTTP hop done in memory. */
class RestClientRoundTripTest {

    private final TestProtectors keys = new TestProtectors(InboundPolicy.REQUIRED);
    private final AtomicReference<String> onTheWire = new AtomicReference<>();
    private final MleServletFilter filter = new MleServletFilter(keys.server, MleRestSettings.defaults());

    private final HttpServlet app = new HttpServlet() {
        @Override protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
            String in = new String(req.getInputStream().readAllBytes());
            res.setContentType("application/json");
            res.getWriter().write(in.isEmpty() ? "{\"id\":1}" : "{\"echo\":" + in + "}");
        }
    };

    /** Feeds each client request through the filter and the app, as a container would. */
    private final ClientHttpRequestFactory inMemory = (uri, method) -> new MockClientHttpRequest(method, uri) {
        @Override protected ClientHttpResponse executeInternal() throws IOException {
            MockHttpServletRequest sreq = new MockHttpServletRequest(method.name(), uri.getPath());
            sreq.setServletPath(uri.getPath());
            getHeaders().forEach((k, v) -> v.forEach(val -> sreq.addHeader(k, val)));
            if (getHeaders().getContentType() != null) sreq.setContentType(getHeaders().getContentType().toString());
            sreq.setContent(getBodyAsBytes());
            onTheWire.set(getBodyAsString());
            MockHttpServletResponse sres = new MockHttpServletResponse();
            try {
                filter.doFilter(sreq, sres, new MockFilterChain(app));
            } catch (Exception e) {
                throw new IOException(e);
            }
            MockClientHttpResponse res = new MockClientHttpResponse(sres.getContentAsByteArray(),
                    HttpStatus.valueOf(sres.getStatus()));
            HttpHeaders h = res.getHeaders();
            for (String name : sres.getHeaderNames()) h.addAll(name, sres.getHeaders(name));
            if (sres.getContentType() != null) h.set("Content-Type", sres.getContentType());
            return res;
        }
    };

    private final MleClientHttpRequestInterceptor interceptor =
            new MleClientHttpRequestInterceptor(keys.client, MleRestSettings.defaults());

    @Test
    void restClientPostRoundTrip() {
        RestClient client = RestClient.builder().requestFactory(inMemory).requestInterceptor(interceptor).build();
        Map<?, ?> reply = client.post().uri("http://bank/payments").contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("amount", 10)).retrieve().body(Map.class);

        assertThat(reply).isEqualTo(Map.of("echo", Map.of("amount", 10)));
        assertThat(onTheWire.get()).doesNotContain("amount").matches("^\\{\"encData\":\"[\\w-]+(\\.[\\w-]*){4}\"}$");
    }

    @Test
    void restTemplateGetRoundTrip() {
        RestTemplate template = new RestTemplate(inMemory);
        template.getInterceptors().add(interceptor);
        Map<?, ?> reply = template.getForObject("http://bank/payments/1", Map.class);
        assertThat(reply).isEqualTo(Map.of("id", 1));
    }

    /** A gateway that answers in clear itself, as an attacker on the path could. */
    private static ClientHttpRequestFactory answersInClear(HttpStatus status) {
        return (uri, method) -> new MockClientHttpRequest(method, uri) {
            @Override protected ClientHttpResponse executeInternal() {
                return new MockClientHttpResponse("{\"approved\":true}".getBytes(), status);
            }
        };
    }

    @Test
    void clearSuccessResponseToAProtectedCallIsRejected() {
        RestClient client = RestClient.builder().requestFactory(answersInClear(HttpStatus.OK))
                .requestInterceptor(interceptor).build();
        assertThatThrownBy(() -> client.post().uri("http://bank/payments").contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("amount", 10)).retrieve().body(Map.class))
                .isInstanceOf(io.mle.core.MleException.class).hasMessageContaining("Unprotected 200");
    }

    private static MockClientHttpResponse json(byte[] body) {
        MockClientHttpResponse res = new MockClientHttpResponse(body, HttpStatus.OK);
        res.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        return res;
    }

    @Test
    void replayedProtectedResponseIsRejected() {
        java.util.concurrent.atomic.AtomicReference<byte[]> recorded = new java.util.concurrent.atomic.AtomicReference<>();
        ClientHttpRequestFactory recordThenReplay = (uri, method) -> {
            ClientHttpRequest real = inMemory.createRequest(uri, method);
            return new MockClientHttpRequest(method, uri) {
                @Override protected ClientHttpResponse executeInternal() throws IOException {
                    if (recorded.get() != null) {
                        return json(recorded.get()); // the old answer again
                    }
                    getHeaders().forEach((k, v) -> real.getHeaders().put(k, v));
                    real.getBody().write(getBodyAsBytes());
                    ClientHttpResponse res = real.execute();
                    byte[] body = res.getBody().readAllBytes();
                    recorded.set(body);
                    return json(body);
                }
            };
        };
        RestClient client = RestClient.builder().requestFactory(recordThenReplay).requestInterceptor(interceptor).build();
        assertThat(client.post().uri("http://bank/payments").contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("amount", 10)).retrieve().body(Map.class)).isEqualTo(Map.of("echo", Map.of("amount", 10)));
        assertThatThrownBy(() -> client.post().uri("http://bank/payments").contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("amount", 99)).retrieve().body(Map.class))
                .isInstanceOf(io.mle.core.MleException.class).extracting("reason")
                .isEqualTo(io.mle.core.MleException.Reason.MISDIRECTED);
    }

    @Test
    void clearErrorResponseFromAGatewayStaysReadable() {
        RestClient client = RestClient.builder().requestFactory(answersInClear(HttpStatus.BAD_GATEWAY))
                .requestInterceptor(interceptor).build();
        assertThatThrownBy(() -> client.post().uri("http://bank/payments").contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("amount", 10)).retrieve().body(Map.class))
                .isInstanceOf(org.springframework.web.client.HttpServerErrorException.BadGateway.class);
    }

    @Test
    void switchedOffSendsPlainBodyWhichARequiredServerRejects() {
        keys.enabled.set(false); // core switch shared by both sides here
        RestClient client = RestClient.builder().requestFactory(inMemory).requestInterceptor(interceptor).build();
        assertThatThrownBy(() -> client.post().uri("http://bank/payments").contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("amount", 10)).retrieve().toBodilessEntity())
                .isInstanceOf(org.springframework.web.client.HttpClientErrorException.BadRequest.class);
        assertThat(onTheWire.get()).contains("amount");
    }
}

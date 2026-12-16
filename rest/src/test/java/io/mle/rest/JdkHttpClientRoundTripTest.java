package io.mle.rest;

import com.sun.net.httpserver.HttpServer;
import io.mle.core.InboundPolicy;
import io.mle.rest.jdk.MleHttpClientSupport;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

/** Real HTTP over localhost: JDK HttpClient helpers against a tiny server using the same wire format. */
class JdkHttpClientRoundTripTest {

    private final TestProtectors keys = new TestProtectors(InboundPolicy.REQUIRED);
    private HttpServer server;

    @AfterEach
    void stop() { if (server != null) server.stop(0); }

    @Test
    void postRoundTrip() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/payments", ex -> {
            var env = MleRestSettings.defaults().envelope();
            String jose = env.unwrap(ex.getRequestBody().readAllBytes()).orElseThrow();
            String in = new String(keys.server.unprotect(jose), StandardCharsets.UTF_8);
            byte[] out = env.wrap(keys.server.protect(("{\"echo\":" + in + "}").getBytes()));
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(200, out.length);
            ex.getResponseBody().write(out);
            ex.close();
        });
        server.start();

        var mle = new MleHttpClientSupport(keys.client, MleRestSettings.defaults());
        var builder = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/payments"))
                .header("Content-Type", "application/json");
        builder.POST(mle.body(builder, "{\"amount\":10}".getBytes()));
        var res = HttpClient.newHttpClient().send(builder.build(), mle.bodyHandler());

        assertThat(res.statusCode()).isEqualTo(200);
        assertThat(new String(res.body(), StandardCharsets.UTF_8)).isEqualTo("{\"echo\":{\"amount\":10}}");
    }

    @Test
    void boundCallAcceptsOnlyTheAnswerToItsOwnRequest() throws Exception {
        java.util.concurrent.atomic.AtomicReference<byte[]> first = new java.util.concurrent.atomic.AtomicReference<>();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/payments", ex -> {
            var env = MleRestSettings.defaults().envelope();
            var request = keys.server.unprotectWithHeaders(env.unwrap(ex.getRequestBody().readAllBytes()).orElseThrow());
            String rid = ex.getRequestHeaders().getFirst(MleRestSettings.REQUEST_ID_HEADER);
            byte[] out = env.wrap(keys.server.protectReply(null, request, "{\"ok\":true}".getBytes(),
                    java.util.Map.of(MleRestSettings.IN_REPLY_TO, rid)));
            if (first.get() == null) first.set(out); else out = first.get(); // second call gets a replay
            ex.sendResponseHeaders(200, out.length);
            ex.getResponseBody().write(out);
            ex.close();
        });
        server.start();
        URI uri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/payments");
        var mle = new MleHttpClientSupport(keys.client, MleRestSettings.defaults());

        var call = mle.call(uri);
        var builder = HttpRequest.newBuilder(uri);
        builder.POST(call.body(builder, "{}".getBytes()));
        assertThat(HttpClient.newHttpClient().send(builder.build(), call.bodyHandler()).body()).isEqualTo("{\"ok\":true}".getBytes());

        var second = mle.call(uri);
        var builder2 = HttpRequest.newBuilder(uri);
        builder2.POST(second.body(builder2, "{}".getBytes()));
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> HttpClient.newHttpClient().send(builder2.build(), second.bodyHandler()))
                .hasRootCauseInstanceOf(io.mle.core.MleException.class)
                .rootCause().hasMessageContaining("another request");
    }
}

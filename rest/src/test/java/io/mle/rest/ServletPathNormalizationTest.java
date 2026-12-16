package io.mle.rest;

import static org.assertj.core.api.Assertions.assertThat;

import io.mle.core.PayloadProtector;
import io.mle.core.key.KeyProviders;
import io.mle.rest.servlet.MleServletFilter;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.File;
import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.apache.catalina.Context;
import org.apache.catalina.startup.Tomcat;
import org.apache.tomcat.util.descriptor.web.FilterDef;
import org.apache.tomcat.util.descriptor.web.FilterMap;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Runs the filter in a real Tomcat: excluded paths and path routes must be matched on the path the
 * container dispatches on, so dot segments, ";" path parameters and percent-encoding cannot make a
 * request look excluded while it still reaches a protected endpoint.
 */
class ServletPathNormalizationTest {

    private static Tomcat tomcat;
    private static int port;

    @BeforeAll
    static void start() throws Exception {
        PayloadProtector protector = PayloadProtector.builder().keyProvider(KeyProviders.generateForTesting()).build();
        MleRestSettings settings = MleRestSettings.builder().excludedPaths(List.of("/actuator/**")).build();
        tomcat = new Tomcat();
        tomcat.setBaseDir(new File("build/tomcat-path-test").getAbsolutePath());
        tomcat.setPort(0);
        tomcat.getConnector();
        Context ctx = tomcat.addContext("", null);
        Tomcat.addServlet(ctx, "app", new HttpServlet() {
            @Override
            protected void doPost(HttpServletRequest req, HttpServletResponse res) throws IOException {
                res.getWriter().write("REACHED");
            }
        });
        ctx.addServletMappingDecoded("/", "app");
        FilterDef def = new FilterDef();
        def.setFilterName("mle");
        def.setFilter(new MleServletFilter(protector, settings));
        ctx.addFilterDef(def);
        FilterMap map = new FilterMap();
        map.setFilterName("mle");
        map.addURLPattern("/*");
        ctx.addFilterMap(map);
        tomcat.start();
        port = tomcat.getConnector().getLocalPort();
    }

    @AfterAll
    static void stop() throws Exception {
        tomcat.stop();
        tomcat.destroy();
    }

    @ParameterizedTest
    @ValueSource(strings = {"/payments/x", "/actuator/..;/payments/x", "/actuator/../payments/x",
            "/actuator/%2e%2e/payments/x", "/actuator;x=y/../payments/x"})
    void plaintextBodyNeverReachesAProtectedPath(String path) throws IOException {
        String response = post(path, "{\"amount\":1000000}");
        assertThat(response).doesNotContain("REACHED").startsWith("HTTP/1.1 400");
    }

    @ParameterizedTest
    @ValueSource(strings = {"/actuator/health", "/actuator/info"})
    void excludedPathsStillSkipTheFilter(String path) throws IOException {
        assertThat(post(path, "{}")).contains("REACHED");
    }

    private static String post(String path, String body) throws IOException {
        try (Socket socket = new Socket("127.0.0.1", port)) {
            String req = "POST " + path + " HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
                    + "Content-Length: " + body.length() + "\r\nConnection: close\r\n\r\n" + body;
            socket.getOutputStream().write(req.getBytes(StandardCharsets.US_ASCII));
            return new String(socket.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        }
    }
}

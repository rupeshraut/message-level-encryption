package io.mle.core.key.vault;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.mle.core.MleException;
import io.mle.core.PayloadProtector;
import io.mle.testing.VirtualThreads;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

/** Runs against a fake Vault HTTP server built on the JDK HttpServer. */
class VaultKeyProviderTest {

    private HttpServer server;
    private String address;
    private final Map<String, String> secrets = new ConcurrentHashMap<>();
    private final Map<String, String> lastHeaders = new ConcurrentHashMap<>();
    private final AtomicInteger reads = new AtomicInteger();
    private final AtomicInteger logins = new AtomicInteger();
    private volatile int forcedStatus;
    private volatile long loginDelayMs;

    @BeforeEach
    void startFakeVault() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/", this::handle);
        server.start();
        address = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private void handle(HttpExchange ex) throws IOException {
        String path = ex.getRequestURI().getPath();
        lastHeaders.put("token", String.valueOf(ex.getRequestHeaders().getFirst("X-Vault-Token")));
        lastHeaders.put("namespace", String.valueOf(ex.getRequestHeaders().getFirst("X-Vault-Namespace")));
        if (forcedStatus != 0) {
            respond(ex, forcedStatus, "{\"errors\":[\"permission denied\"]}");
            return;
        }
        if (path.equals("/v1/auth/approle/login")) {
            logins.incrementAndGet();
            if (loginDelayMs > 0) {
                try {
                    Thread.sleep(loginDelayMs);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            String body = new String(ex.getRequestBody().readAllBytes(), UTF_8);
            boolean ok = body.contains("\"role_id\":\"role-1\"") && body.contains("\"secret_id\":\"s3cret\"");
            respond(ex, ok ? 200 : 400, ok ? "{\"auth\":{\"client_token\":\"approle-token\",\"lease_duration\":3600}}" : "{}");
            return;
        }
        String token = ex.getRequestHeaders().getFirst("X-Vault-Token");
        if (!"root".equals(token) && !"approle-token".equals(token)) {
            respond(ex, 403, "{\"errors\":[\"permission denied\"]}");
            return;
        }
        String secret = secrets.get(path);
        if (secret == null) {
            respond(ex, 404, "{\"errors\":[]}");
            return;
        }
        reads.incrementAndGet();
        respond(ex, 200, secret);
    }

    private static void respond(HttpExchange ex, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(UTF_8);
        ex.getResponseHeaders().add("Content-Type", "application/json");
        ex.sendResponseHeaders(status, bytes.length);
        ex.getResponseBody().write(bytes);
        ex.close();
    }

    private void putKv2(String path, Map<String, Object> data) {
        secrets.put("/v1/secret/data/" + path,
                JSONObjectUtils.toJSONString(Map.of("data", Map.of("data", data, "metadata", Map.of("version", 1)))));
    }

    private static JWKSet keys(String suffix) throws Exception {
        RSAKey sig = new RSAKeyGenerator(2048).keyID("sig-" + suffix).keyUse(KeyUse.SIGNATURE).generate();
        RSAKey enc = new RSAKeyGenerator(2048).keyID("enc-" + suffix).keyUse(KeyUse.ENCRYPTION).generate();
        return new JWKSet(List.<JWK>of(sig, enc));
    }

    private void putLoopback(String path, JWKSet set, boolean asObject) {
        Object own = asObject ? set.toJSONObject(false) : set.toString(false);
        Object peer = asObject ? set.toPublicJWKSet().toJSONObject() : set.toPublicJWKSet().toString();
        putKv2(path, Map.of("own-jwks", own, "peer-jwks", peer));
    }

    @Test
    void readsJwksStringsFromKv2WithToken() throws Exception {
        putLoopback("mle/app", keys("1"), false);
        VaultKeyProvider keys = VaultKeyProvider.builder()
                .address(address).allowInsecure(true).auth(VaultAuth.token("root")).namespace("team-a").secretPath("mle/app").build();

        PayloadProtector p = PayloadProtector.builder().keyProvider(keys).build();

        assertThat(p.unprotect(p.protect("hi".getBytes(UTF_8)))).isEqualTo("hi".getBytes(UTF_8));
        assertThat(lastHeaders).containsEntry("token", "root").containsEntry("namespace", "team-a");
    }

    @Test
    void readsJwksObjectsWithAppRoleLogin() throws Exception {
        putLoopback("mle/app", keys("1"), true);
        VaultKeyProvider keys = VaultKeyProvider.builder()
                .address(address).allowInsecure(true).auth(VaultAuth.appRole("role-1", "s3cret")).secretPath("mle/app").build();

        PayloadProtector p = PayloadProtector.builder().keyProvider(keys).build();
        p.unprotect(p.protect("hi".getBytes(UTF_8)));

        assertThat(logins).hasValue(1);
        assertThat(lastHeaders).containsEntry("token", "approle-token");
    }

    @Test
    void slowAppRoleLoginOnVirtualThreadsLogsInOnceWithoutPinning() throws Exception {
        Assumptions.assumeTrue(VirtualThreads.available(), "virtual threads need Java 21+");
        putLoopback("mle/app", keys("1"), true);
        loginDelayMs = 300;
        VaultClient client = new VaultClient(HttpClient.newHttpClient(), URI.create(address), null,
                VaultAuth.appRole("role-1", "s3cret"), Duration.ofSeconds(10), Clock.systemUTC());

        // 100 virtual threads need a token at once: one logs in (a blocking HTTP call), the rest wait
        // on the lock. With a synchronized login, Java 21-23 pins the carrier during the HTTP call
        // and blocks every other caller on the monitor.
        List<String> pinned = VirtualThreads.runAndReportPinning(() -> VirtualThreads.runConcurrently(100,
                () -> client.readSecret("secret", "mle/app", 2)));

        assertThat(pinned).isEmpty();
        assertThat(logins).hasValue(1);
        assertThat(reads).hasValue(100);
    }

    @Test
    void peerKeysFromSeparateSecretAreStrippedToPublic() throws Exception {
        JWKSet set = keys("1");
        putKv2("mle/own", Map.of("own-jwks", set.toString(false)));
        putKv2("mle/partner", Map.of("peer-jwks", set.toString(false))); // private parts on purpose
        VaultKeyProvider keys = VaultKeyProvider.builder()
                .address(address).allowInsecure(true).auth(VaultAuth.token("root"))
                .secretPath("mle/own").peerSecretPath("mle/partner").build();

        assertThat(keys.encryptionKey().isPrivate()).isFalse();
        assertThat(keys.signingKey().isPrivate()).isTrue();
    }

    @Test
    void cachesAndPicksUpRotatedKeysAfterRefreshInterval() throws Exception {
        putLoopback("mle/app", keys("old"), false);
        MutableClock clock = new MutableClock();
        VaultKeyProvider keys = VaultKeyProvider.builder()
                .address(address).allowInsecure(true).auth(VaultAuth.token("root")).secretPath("mle/app")
                .refreshInterval(Duration.ofMinutes(5)).clock(clock).build();

        assertThat(keys.signingKey().getKeyID()).isEqualTo("sig-old");
        keys.signingKey();
        keys.encryptionKey();
        assertThat(reads).hasValue(2); // own + peer, once each

        putLoopback("mle/app", keys("new"), false);
        assertThat(keys.signingKey().getKeyID()).isEqualTo("sig-old");
        clock.advance(Duration.ofMinutes(6));
        assertThat(keys.signingKey().getKeyID()).isEqualTo("sig-new");
    }

    @Test
    void keepsLastGoodKeysWhenVaultIsDown() throws Exception {
        putLoopback("mle/app", keys("1"), false);
        MutableClock clock = new MutableClock();
        VaultKeyProvider keys = VaultKeyProvider.builder()
                .address(address).allowInsecure(true).auth(VaultAuth.token("root")).secretPath("mle/app").clock(clock).build();
        keys.signingKey();

        forcedStatus = 503;
        clock.advance(Duration.ofHours(1));

        assertThat(keys.signingKey().getKeyID()).isEqualTo("sig-1");
    }

    @Test
    void failsClosedOnceKeysAreOlderThanMaxStaleness() throws Exception {
        putLoopback("mle/app", keys("1"), false);
        MutableClock clock = new MutableClock();
        VaultKeyProvider keys = VaultKeyProvider.builder()
                .address(address).allowInsecure(true).auth(VaultAuth.token("root")).secretPath("mle/app")
                .maxStaleness(Duration.ofHours(2)).clock(clock).build();
        keys.signingKey();

        forcedStatus = 503;
        clock.advance(Duration.ofHours(3));

        assertThatThrownBy(keys::signingKey).isInstanceOf(MleException.class).hasMessageContaining("last refreshed");
    }

    @Test
    void plainHttpVaultIsRefusedByDefault() {
        assertThatThrownBy(() -> VaultKeyProvider.builder()
                .address("http://vault.example.com:8200").auth(VaultAuth.token("t")).secretPath("mle/app").build())
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("https");
    }

    @Test
    void failsClearlyWhenNothingWasEverLoaded() {
        VaultKeyProvider keys = VaultKeyProvider.builder()
                .address(address).allowInsecure(true).auth(VaultAuth.token("wrong")).secretPath("mle/app").build();

        assertThatThrownBy(keys::signingKey)
                .isInstanceOf(MleException.class)
                .hasMessageContaining("HTTP 403")
                .extracting(e -> ((MleException) e).reason())
                .isEqualTo(MleException.Reason.KEY_NOT_FOUND);
    }

    @Test
    void missingFieldIsReported() {
        putKv2("mle/app", Map.of("something-else", "x"));
        VaultKeyProvider keys = VaultKeyProvider.builder()
                .address(address).allowInsecure(true).auth(VaultAuth.token("root")).secretPath("mle/app").build();

        assertThatThrownBy(keys::signingKey).isInstanceOf(MleException.class).hasMessageContaining("own-jwks");
    }

    @Test
    void kvVersion1() throws Exception {
        JWKSet set = keys("1");
        secrets.put("/v1/kv/mle/app", JSONObjectUtils.toJSONString(
                Map.of("data", Map.of("own-jwks", set.toString(false), "peer-jwks", set.toPublicJWKSet().toString()))));
        VaultKeyProvider keys = VaultKeyProvider.builder()
                .address(address).allowInsecure(true).auth(VaultAuth.token("root")).mount("kv").kvVersion(1).secretPath("mle/app").build();

        assertThat(keys.signingKey().getKeyID()).isEqualTo("sig-1");
    }

    @Test
    void tokenIsNotPrinted() {
        assertThat(VaultAuth.token("hvs.secret").toString()).doesNotContain("hvs.secret");
        assertThat(VaultAuth.appRole("r", "s3cret").toString()).doesNotContain("s3cret");
    }

    private static final class MutableClock extends Clock {
        private Instant now = Instant.parse("2026-12-12T00:00:00Z");

        void advance(Duration d) {
            now = now.plus(d);
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}

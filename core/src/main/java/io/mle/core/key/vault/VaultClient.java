package io.mle.core.key.vault;

import com.nimbusds.jose.util.JSONObjectUtils;
import io.mle.core.MleException;
import io.mle.core.MleException.Reason;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.locks.ReentrantLock;

/** Minimal Vault HTTP client on the JDK HttpClient: KV v1/v2 reads and AppRole login. */
final class VaultClient {

    private final HttpClient http;
    private final URI address;
    private final String namespace;
    private final VaultAuth auth;
    private final Duration timeout;
    private final Clock clock;

    /**
     * Guards the AppRole login. A lock rather than {@code synchronized}: the login is a blocking HTTP
     * call, and on Java 21-23 a virtual thread blocked inside a monitor pins its carrier thread.
     */
    private final ReentrantLock loginLock = new ReentrantLock();
    /** Token and expiry published together, so the lock-free fast path never pairs a token with the wrong expiry. */
    private volatile Lease lease;

    private record Lease(String token, Instant expiry) {
        boolean validAt(Instant now) {
            return now.isBefore(expiry);
        }
    }

    VaultClient(HttpClient http, URI address, String namespace, VaultAuth auth, Duration timeout, Clock clock) {
        this.http = http;
        this.address = address;
        this.namespace = namespace;
        this.auth = auth;
        this.timeout = timeout;
        this.clock = clock;
    }

    /** Reads the key/value data of a secret. */
    Map<String, Object> readSecret(String mount, String path, int kvVersion) {
        String apiPath = kvVersion == 2 ? mount + "/data/" + path : mount + "/" + path;
        Map<String, Object> body = send(request(apiPath).header("X-Vault-Token", token()).GET(), apiPath);
        try {
            Map<String, Object> data = JSONObjectUtils.getJSONObject(body, "data");
            if (data != null && kvVersion == 2) {
                data = JSONObjectUtils.getJSONObject(data, "data");
            }
            if (data == null) {
                throw new MleException(Reason.KEY_NOT_FOUND, "Vault secret " + apiPath + " has no data");
            }
            return data;
        } catch (ParseException e) {
            throw new MleException(Reason.KEY_NOT_FOUND, "Unexpected Vault response for " + apiPath, e);
        }
    }

    private String token() {
        if (auth instanceof VaultAuth.Token t) {
            return t.token();
        }
        Lease current = lease;
        if (current != null && current.validAt(clock.instant())) {
            return current.token();
        }
        loginLock.lock();
        try {
            current = lease;
            if (current != null && current.validAt(clock.instant())) {
                return current.token();
            }
            current = login((VaultAuth.AppRole) auth);
            lease = current;
            return current.token();
        } finally {
            loginLock.unlock();
        }
    }

    private Lease login(VaultAuth.AppRole role) {
        String apiPath = "auth/" + role.mount() + "/login";
        HttpRequest.Builder req = request(apiPath)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(JSONObjectUtils.toJSONString(role.loginBody())));
        Map<String, Object> body = send(req, apiPath);
        try {
            Map<String, Object> authBlock = JSONObjectUtils.getJSONObject(body, "auth");
            String token = JSONObjectUtils.getString(authBlock, "client_token");
            if (token == null) {
                throw new MleException(Reason.KEY_NOT_FOUND, "Vault AppRole login returned no client_token");
            }
            long seconds = authBlock.get("lease_duration") instanceof Number n ? n.longValue() : 0L;
            // Log in again at 80% of the lease; a zero lease means a non-expiring token.
            return new Lease(token, seconds > 0 ? clock.instant().plusSeconds(seconds * 8 / 10) : Instant.MAX);
        } catch (ParseException | NullPointerException e) {
            throw new MleException(Reason.KEY_NOT_FOUND, "Unexpected Vault AppRole login response", e);
        }
    }

    private HttpRequest.Builder request(String apiPath) {
        HttpRequest.Builder b = HttpRequest.newBuilder(address.resolve("/v1/" + apiPath)).timeout(timeout);
        if (namespace != null && !namespace.isBlank()) {
            b.header("X-Vault-Namespace", namespace);
        }
        return b;
    }

    private Map<String, Object> send(HttpRequest.Builder req, String apiPath) {
        HttpResponse<String> resp;
        try {
            resp = http.send(req.build(), HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            throw new MleException(Reason.KEY_NOT_FOUND, "Vault request to " + apiPath + " failed: " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new MleException(Reason.KEY_NOT_FOUND, "Interrupted calling Vault " + apiPath, e);
        }
        if (resp.statusCode() / 100 != 2) {
            // Vault error bodies do not contain secrets, but keep the message short.
            throw new MleException(Reason.KEY_NOT_FOUND, "Vault " + apiPath + " returned HTTP " + resp.statusCode());
        }
        try {
            return JSONObjectUtils.parse(resp.body());
        } catch (ParseException e) {
            throw new MleException(Reason.KEY_NOT_FOUND, "Vault " + apiPath + " returned invalid JSON", e);
        }
    }
}

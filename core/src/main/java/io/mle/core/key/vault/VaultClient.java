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

/** Minimal Vault HTTP client on the JDK HttpClient: KV v1/v2 reads and AppRole login. */
final class VaultClient {

    private final HttpClient http;
    private final URI address;
    private final String namespace;
    private final VaultAuth auth;
    private final Duration timeout;
    private final Clock clock;

    private String cachedToken;
    private Instant tokenExpiry = Instant.MIN;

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

    private synchronized String token() {
        if (auth instanceof VaultAuth.Token t) {
            return t.token();
        }
        VaultAuth.AppRole role = (VaultAuth.AppRole) auth;
        if (cachedToken != null && clock.instant().isBefore(tokenExpiry)) {
            return cachedToken;
        }
        String apiPath = "auth/" + role.mount() + "/login";
        HttpRequest.Builder req = request(apiPath)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(JSONObjectUtils.toJSONString(role.loginBody())));
        Map<String, Object> body = send(req, apiPath);
        try {
            Map<String, Object> authBlock = JSONObjectUtils.getJSONObject(body, "auth");
            cachedToken = JSONObjectUtils.getString(authBlock, "client_token");
            long lease = authBlock.get("lease_duration") instanceof Number n ? n.longValue() : 0L;
            // Log in again at 80% of the lease; a zero lease means a non-expiring token.
            tokenExpiry = lease > 0 ? clock.instant().plusSeconds(lease * 8 / 10) : Instant.MAX;
            return cachedToken;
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

package io.mle.rest.jdk;

import io.mle.core.PayloadProtector;
import io.mle.rest.MleRestSettings;

import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Objects;

/**
 * Helpers for {@link java.net.http.HttpClient}, which has no interceptor chain. No Spring needed.
 *
 * <pre>{@code
 * var mle = new MleHttpClientSupport(protector, MleRestSettings.defaults());
 * var builder = HttpRequest.newBuilder(uri).header("Content-Type", "application/json");
 * builder.POST(mle.body(builder, json));
 * HttpResponse<byte[]> res = client.send(builder.build(), mle.bodyHandler());
 * }</pre>
 */
public final class MleHttpClientSupport {

    private final PayloadProtector protector;
    private final MleRestSettings settings;

    public MleHttpClientSupport(PayloadProtector protector, MleRestSettings settings) {
        this.protector = Objects.requireNonNull(protector, "protector");
        this.settings = Objects.requireNonNull(settings, "settings");
    }

    private boolean active() { return settings.isEnabled() && protector.isEnabled(); }

    /** Returns a publisher with the {@code {"encData": "..."}} body and asks for a protected response. */
    public HttpRequest.BodyPublisher body(HttpRequest.Builder builder, byte[] plaintext) {
        if (!active()) return HttpRequest.BodyPublishers.ofByteArray(plaintext);
        builder.setHeader(MleRestSettings.ACCEPT_HEADER, MleRestSettings.ACCEPT_VALUE);
        return HttpRequest.BodyPublishers.ofByteArray(settings.envelope().wrap(protector.protect(plaintext)));
    }

    /** For requests without a body (GET, DELETE): asks the server to protect its response. */
    public HttpRequest.Builder acceptProtected(HttpRequest.Builder builder) {
        return active() ? builder.setHeader(MleRestSettings.ACCEPT_HEADER, MleRestSettings.ACCEPT_VALUE) : builder;
    }

    /** Body handler that returns plaintext bytes, unwrapping and unprotecting envelope responses. */
    public HttpResponse.BodyHandler<byte[]> bodyHandler() {
        return info -> HttpResponse.BodySubscribers.mapping(HttpResponse.BodySubscribers.ofByteArray(),
                raw -> settings.envelope().unwrap(raw).map(protector::unprotect).orElse(raw));
    }
}

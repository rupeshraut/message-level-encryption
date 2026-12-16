package io.mle.rest.jdk;

import io.mle.core.PayloadProtector;
import io.mle.core.route.Destination;
import io.mle.rest.MleRestSettings;

import java.net.URI;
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
 *
 * With several partners, pass the target URI so its route picks the partner key and sender allow-list:
 * {@code mle.body(uri, builder, json)} and {@code mle.bodyHandler(uri)}.
 */
public final class MleHttpClientSupport {

    private final PayloadProtector protector;
    private final MleRestSettings settings;

    public MleHttpClientSupport(PayloadProtector protector, MleRestSettings settings) {
        this.protector = Objects.requireNonNull(protector, "protector");
        this.settings = Objects.requireNonNull(settings, "settings");
    }

    private boolean active(Destination d) { return settings.isEnabled() && protector.isEnabled(d); }

    /** Returns a publisher with the {@code {"encData": "..."}} body and asks for a protected response. Default route. */
    public HttpRequest.BodyPublisher body(HttpRequest.Builder builder, byte[] plaintext) {
        return body((Destination) null, builder, plaintext);
    }

    /** Like {@link #body(HttpRequest.Builder, byte[])}, encrypted with the route of {@code uri}. */
    public HttpRequest.BodyPublisher body(URI uri, HttpRequest.Builder builder, byte[] plaintext) {
        return body(Destination.url(uri), builder, plaintext);
    }

    private HttpRequest.BodyPublisher body(Destination d, HttpRequest.Builder builder, byte[] plaintext) {
        if (!active(d)) return HttpRequest.BodyPublishers.ofByteArray(plaintext);
        builder.setHeader(MleRestSettings.ACCEPT_HEADER, MleRestSettings.ACCEPT_VALUE);
        return HttpRequest.BodyPublishers.ofByteArray(settings.envelope().wrap(protector.protect(d, plaintext)));
    }

    /** For requests without a body (GET, DELETE): asks the server to protect its response. */
    public HttpRequest.Builder acceptProtected(HttpRequest.Builder builder) {
        return active(null) ? builder.setHeader(MleRestSettings.ACCEPT_HEADER, MleRestSettings.ACCEPT_VALUE) : builder;
    }

    /** Body handler that returns plaintext bytes, unwrapping and unprotecting envelope responses. Default route. */
    public HttpResponse.BodyHandler<byte[]> bodyHandler() {
        return bodyHandler((Destination) null);
    }

    /** Like {@link #bodyHandler()}, checking the response signer against the route of {@code uri}. */
    public HttpResponse.BodyHandler<byte[]> bodyHandler(URI uri) {
        return bodyHandler(Destination.url(uri));
    }

    private HttpResponse.BodyHandler<byte[]> bodyHandler(Destination d) {
        return info -> HttpResponse.BodySubscribers.mapping(HttpResponse.BodySubscribers.ofByteArray(), raw -> {
            java.util.Optional<String> jose = settings.envelope().unwrap(raw);
            if (jose.isPresent()) {
                return protector.unprotectWithHeaders(d, jose.get()).payload();
            }
            // A successful answer must be protected while protection is on and inbound policy is REQUIRED;
            // error responses (gateways) stay readable.
            if (active(d) && raw.length > 0 && info.statusCode() / 100 == 2
                    && protector.inboundPolicy(d) == io.mle.core.InboundPolicy.REQUIRED) {
                throw new io.mle.core.MleException(io.mle.core.MleException.Reason.UNPROTECTED_PAYLOAD,
                        "Unprotected " + info.statusCode() + " response");
            }
            return raw;
        });
    }
}

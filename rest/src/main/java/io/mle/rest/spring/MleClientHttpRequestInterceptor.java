package io.mle.rest.spring;

import io.mle.core.PayloadProtector;
import io.mle.rest.MleRestSettings;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpRequest;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.client.ClientHttpRequestExecution;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.http.client.ClientHttpResponse;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Objects;
import java.util.Optional;

/**
 * Spring client interceptor for {@code RestClient} and {@code RestTemplate}: wraps outgoing bodies
 * as {@code {"encData": "<JWE>"}} and unwraps responses in that shape. Add it to the clients that
 * talk to MLE peers, for example {@code RestClient.builder().requestInterceptor(interceptor)}.
 *
 * <p>Not for {@code WebClient}, which is reactive and needs an {@code ExchangeFilterFunction}.
 */
public class MleClientHttpRequestInterceptor implements ClientHttpRequestInterceptor {

    private final PayloadProtector protector;
    private final MleRestSettings settings;

    public MleClientHttpRequestInterceptor(PayloadProtector protector, MleRestSettings settings) {
        this.protector = Objects.requireNonNull(protector, "protector");
        this.settings = Objects.requireNonNull(settings, "settings");
    }

    @Override
    public ClientHttpResponse intercept(HttpRequest request, byte[] body, ClientHttpRequestExecution execution)
            throws IOException {
        if (!settings.isEnabled() || !protector.isEnabled()) {
            return execution.execute(request, body);
        }
        HttpHeaders headers = request.getHeaders();
        byte[] outgoing = body;
        if (body != null && body.length > 0) {
            outgoing = settings.envelope().wrap(protector.protect(body));
            headers.setContentLength(outgoing.length);
        }
        headers.set(MleRestSettings.ACCEPT_HEADER, MleRestSettings.ACCEPT_VALUE);

        ClientHttpResponse response = execution.execute(request, outgoing);
        byte[] raw;
        try (InputStream in = response.getBody()) {
            raw = in.readAllBytes();
        }
        Optional<String> jose = settings.envelope().unwrap(raw);
        byte[] plaintext;
        try {
            // Plain responses (errors from gateways, unprotected peers) are handed back unchanged.
            plaintext = jose.isPresent() ? protector.unprotect(jose.get()) : raw;
        } finally {
            response.close();
        }
        return new BufferedResponse(response, plaintext);
    }

    private static final class BufferedResponse implements ClientHttpResponse {
        private final ClientHttpResponse delegate;
        private final byte[] body;
        private final HttpHeaders headers;

        BufferedResponse(ClientHttpResponse delegate, byte[] body) {
            this.delegate = delegate;
            this.body = body;
            HttpHeaders copy = new HttpHeaders();
            copy.putAll(delegate.getHeaders());
            copy.remove(HttpHeaders.TRANSFER_ENCODING);
            copy.setContentLength(body.length);
            this.headers = HttpHeaders.readOnlyHttpHeaders(copy);
        }

        @Override public HttpStatusCode getStatusCode() throws IOException { return delegate.getStatusCode(); }
        @Override public String getStatusText() throws IOException { return delegate.getStatusText(); }
        @Override public HttpHeaders getHeaders() { return headers; }
        @Override public InputStream getBody() { return new ByteArrayInputStream(body); }
        @Override public void close() { }
    }
}

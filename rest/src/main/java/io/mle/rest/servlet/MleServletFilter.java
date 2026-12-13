package io.mle.rest.servlet;

import io.mle.core.InboundPolicy;
import io.mle.core.MleException;
import io.mle.core.PayloadProtector;
import io.mle.rest.MleRestSettings;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import java.io.IOException;
import java.util.Objects;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Jakarta Servlet filter that decrypts and verifies {@code {"encData": "..."}} request bodies and
 * protects response bodies the same way. Needs no Spring: register it in web.xml, with
 * {@code ServletContext.addFilter}, or let the Spring Boot auto-configuration do it.
 *
 * <p>A body that is not an envelope is rejected with 400 when core's inbound policy is REQUIRED
 * and passed through when it is OPTIONAL. A body that fails decryption or signature verification
 * also gets 400 with no detail.
 *
 * <p>Synchronous requests only in this version (no async servlet support).
 */
public class MleServletFilter implements Filter {

    private static final Logger LOG = Logger.getLogger(MleServletFilter.class.getName());

    private final PayloadProtector protector;
    private final MleRestSettings settings;

    public MleServletFilter(PayloadProtector protector, MleRestSettings settings) {
        this.protector = Objects.requireNonNull(protector, "protector");
        this.settings = Objects.requireNonNull(settings, "settings");
    }

    @Override
    public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain)
            throws IOException, ServletException {
        if (!(req instanceof HttpServletRequest request) || !(res instanceof HttpServletResponse response)
                || !settings.isEnabled() || !protector.isEnabled() || settings.isExcluded(pathOf(request))) {
            chain.doFilter(req, res);
            return;
        }

        HttpServletRequest downstreamRequest = request;
        boolean protectedRequest = false;

        if (hasBody(request)) {
            byte[] raw = request.getInputStream().readAllBytes();
            Optional<String> jose = settings.envelope().unwrap(raw);
            byte[] body;
            if (jose.isPresent()) {
                try {
                    body = protector.unprotect(jose.get());
                } catch (MleException e) {
                    LOG.log(Level.FINE, "Rejected protected request", e);
                    response.sendError(HttpServletResponse.SC_BAD_REQUEST);
                    return;
                }
                protectedRequest = true;
            } else if (protector.inboundPolicy() == InboundPolicy.REQUIRED) {
                response.sendError(HttpServletResponse.SC_BAD_REQUEST);
                return;
            } else {
                body = raw;
            }
            // The stream was consumed, so the application always gets a re-readable copy.
            downstreamRequest = new DecryptedRequest(request, body);
        }

        boolean protectResponse = settings.isEncryptResponses()
                && (protectedRequest || MleRestSettings.ACCEPT_VALUE.equalsIgnoreCase(
                        request.getHeader(MleRestSettings.ACCEPT_HEADER)));
        if (!protectResponse) {
            chain.doFilter(downstreamRequest, response);
            return;
        }

        BufferingResponse buffered = new BufferingResponse(response);
        chain.doFilter(downstreamRequest, buffered);
        byte[] body = buffered.toByteArray();
        if (body.length == 0) {
            response.setContentLength(0);
            return;
        }
        byte[] envelope = settings.envelope().wrap(protector.protect(body));
        response.setContentType(MleRestSettings.JSON_MEDIA_TYPE);
        response.setContentLength(envelope.length);
        response.getOutputStream().write(envelope);
        response.flushBuffer();
    }

    private static String pathOf(HttpServletRequest request) {
        String uri = request.getRequestURI();
        String ctx = request.getContextPath();
        return (uri != null && ctx != null && !ctx.isEmpty() && uri.startsWith(ctx)) ? uri.substring(ctx.length()) : uri;
    }

    private static boolean hasBody(HttpServletRequest request) {
        return request.getContentLengthLong() > 0 || request.getHeader("Transfer-Encoding") != null;
    }
}

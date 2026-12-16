package io.mle.rest.servlet;

import io.mle.core.InboundPolicy;
import io.mle.core.MleException;
import io.mle.core.PayloadProtector;
import io.mle.core.UnprotectedPayload;
import io.mle.core.route.Destination;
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
 * <p>Several partners: the request path is the route key ({@code path} routes, e.g.
 * {@code /payments/**}). A route can restrict which partner signing keys may call it (others get
 * 403) and switch protection off for it. The response is encrypted back to whoever signed the
 * request (see {@link io.mle.core.route.Routes} for how the reply key is found); for bodiless
 * requests that ask for a protected response, the route's {@code encryptTo} or the default key is used.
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
                || settings.isExcluded(pathOf(request))) {
            chain.doFilter(req, res);
            return;
        }
        Destination destination = Destination.httpPath(pathOf(request));
        // The switches only control whether responses are protected. Requests are always checked:
        // a clear body is accepted only under an explicit OPTIONAL inbound policy.
        boolean outbound = settings.isEnabled() && protector.isEnabled(destination);

        HttpServletRequest downstreamRequest = request;
        boolean protectedRequest = false;
        UnprotectedPayload inbound = null;

        if (hasBody(request)) {
            byte[] raw = request.getInputStream().readAllBytes();
            Optional<String> jose = settings.envelope().unwrap(raw);
            byte[] body;
            if (jose.isPresent()) {
                try {
                    inbound = protector.unprotectWithHeaders(destination, jose.get());
                    body = inbound.payload();
                } catch (MleException e) {
                    LOG.log(Level.FINE, "Rejected protected request", e);
                    response.sendError(e.reason() == MleException.Reason.SENDER_NOT_ALLOWED
                            ? HttpServletResponse.SC_FORBIDDEN : HttpServletResponse.SC_BAD_REQUEST);
                    return;
                }
                protectedRequest = true;
            } else if (protector.inboundPolicy(destination) == InboundPolicy.REQUIRED) {
                response.sendError(HttpServletResponse.SC_BAD_REQUEST);
                return;
            } else {
                body = raw;
            }
            // The stream was consumed, so the application always gets a re-readable copy.
            downstreamRequest = new DecryptedRequest(request, body);
        }

        boolean protectResponse = outbound && settings.isEncryptResponses()
                && (protectedRequest || MleRestSettings.ACCEPT_VALUE.equalsIgnoreCase(
                        request.getHeader(MleRestSettings.ACCEPT_HEADER)));
        if (!protectResponse) {
            chain.doFilter(downstreamRequest, response);
            confirmProcessed(inbound);
            return;
        }

        BufferingResponse buffered = new BufferingResponse(response);
        chain.doFilter(downstreamRequest, buffered);
        confirmProcessed(inbound);
        byte[] body = buffered.toByteArray();
        if (body.length == 0) {
            response.setContentLength(0);
            return;
        }
        String requestId = MleRestSettings.validRequestId(request.getHeader(MleRestSettings.REQUEST_ID_HEADER));
        java.util.Map<String, Object> replyHeaders = requestId == null ? java.util.Map.of()
                : java.util.Map.of(MleRestSettings.IN_REPLY_TO, requestId);
        byte[] envelope = settings.envelope().wrap(protector.protectReply(destination, inbound, body, replyHeaders));
        response.setContentType(MleRestSettings.JSON_MEDIA_TYPE);
        response.setContentLength(envelope.length);
        response.getOutputStream().write(envelope);
        response.flushBuffer();
    }

    /** Records the request's message id once the application handled it (AFTER_PROCESSING routes). */
    private void confirmProcessed(UnprotectedPayload inbound) {
        if (inbound != null && inbound.pendingMark() != null) {
            protector.confirmProcessed(inbound.pendingMark());
        }
    }

    /**
     * The path the container dispatches on: decoded and normalized ({@code servletPath + pathInfo}),
     * never the raw {@code getRequestURI()}. The raw URI keeps {@code ..}, {@code ;} path parameters and
     * percent-encoding, so {@code /actuator/..;/payments} would match an excluded {@code /actuator/**}
     * (or miss a {@code /payments/**} route) while the container still routes it to {@code /payments}.
     */
    static String pathOf(HttpServletRequest request) {
        String servletPath = request.getServletPath();
        String pathInfo = request.getPathInfo();
        String path = (servletPath == null ? "" : servletPath) + (pathInfo == null ? "" : pathInfo);
        return path.isEmpty() ? "/" : path;
    }

    private static boolean hasBody(HttpServletRequest request) {
        return request.getContentLengthLong() > 0 || request.getHeader("Transfer-Encoding") != null;
    }
}

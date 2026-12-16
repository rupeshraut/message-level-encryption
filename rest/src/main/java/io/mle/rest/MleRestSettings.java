package io.mle.rest;

import java.util.List;
import java.util.Objects;
import java.util.function.BooleanSupplier;

/**
 * Transport settings shared by every REST integration (servlet filter, Spring client
 * interceptor, JDK HttpClient helpers). Framework free.
 *
 * <p>Wire format: the HTTP body stays {@code application/json} and carries the compact JOSE
 * string from core in one field, {@code {"encData": "<JWE>"}}. The plaintext inside is the
 * original JSON body. A caller that sends no body (for example a GET) but wants a protected
 * response sends {@code X-MLE-Accept: jose}.
 */
public final class MleRestSettings {

    public static final String DEFAULT_ENVELOPE_FIELD = "encData";
    public static final String ACCEPT_HEADER = "X-MLE-Accept";
    public static final String ACCEPT_VALUE = "jose";
    public static final String JSON_MEDIA_TYPE = "application/json";

    /**
     * Request header with a random id the client picks per call. The server signs it into the protected
     * response as {@value #IN_REPLY_TO}, so the client can tell its own answer from a replayed one.
     */
    public static final String REQUEST_ID_HEADER = "X-MLE-Request-Id";

    /** Signed response header carrying the request id the response answers. */
    public static final String IN_REPLY_TO = "irt";

    private static final java.util.regex.Pattern REQUEST_ID = java.util.regex.Pattern.compile("[A-Za-z0-9_-]{1,64}");

    /** A fresh request id for {@link #REQUEST_ID_HEADER}. */
    public static String newRequestId() {
        return java.util.UUID.randomUUID().toString();
    }

    /** The request id if it is well formed, otherwise {@code null}. */
    public static String validRequestId(String value) {
        return value != null && REQUEST_ID.matcher(value).matches() ? value : null;
    }

    /**
     * Checks that a protected response answers {@code requestId}. A missing {@value #IN_REPLY_TO} is accepted
     * only when the protector does not require binding (partners on older versions).
     */
    public static void checkInReplyTo(io.mle.core.PayloadProtector protector, io.mle.core.UnprotectedPayload response,
                                      String requestId) {
        Object irt = response.headers().get(IN_REPLY_TO);
        if (irt == null ? protector.requiresBinding() : !irt.equals(requestId)) {
            throw new io.mle.core.MleException(io.mle.core.MleException.Reason.MISDIRECTED,
                    irt == null ? "Protected response does not say which request it answers"
                            : "Protected response answers another request (replayed or swapped)");
        }
    }

    private final BooleanSupplier enabled;
    private final boolean encryptResponses;
    private final List<String> excludedPaths;
    private final JsonEnvelope envelope;

    private MleRestSettings(Builder b) {
        this.enabled = b.enabled;
        this.encryptResponses = b.encryptResponses;
        this.excludedPaths = List.copyOf(b.excludedPaths);
        this.envelope = new JsonEnvelope(b.envelopeField);
    }

    public static Builder builder() { return new Builder(); }

    public static MleRestSettings defaults() { return builder().build(); }

    /**
     * REST-specific switch, checked on every message. Encryption happens only when this AND
     * {@code PayloadProtector.isEnabled()} (the core-wide switch) are both true.
     * Whether plain inbound bodies are accepted is decided by core's {@code InboundPolicy}.
     */
    public boolean isEnabled() { return enabled.getAsBoolean(); }

    /** Server side: protect the response when the request was protected or asked for it. */
    public boolean isEncryptResponses() { return encryptResponses; }

    /** Server side: paths that skip the filter. Exact match, or prefix match when the entry ends with {@code /**}. */
    public List<String> getExcludedPaths() { return excludedPaths; }

    /** Reads and writes the {@code {"encData": "..."}} body. */
    public JsonEnvelope envelope() { return envelope; }

    public boolean isExcluded(String path) {
        if (path == null) return false;
        for (String p : excludedPaths) {
            if (p.endsWith("/**")) {
                String prefix = p.substring(0, p.length() - 3);
                if (path.equals(prefix) || path.startsWith(prefix + "/")) return true;
            } else if (path.equals(p)) {
                return true;
            }
        }
        return false;
    }

    public static final class Builder {
        private BooleanSupplier enabled = () -> true;
        private boolean encryptResponses = true;
        private List<String> excludedPaths = List.of();
        private String envelopeField = DEFAULT_ENVELOPE_FIELD;

        public Builder enabled(boolean value) { this.enabled = () -> value; return this; }
        public Builder enabled(BooleanSupplier value) { this.enabled = Objects.requireNonNull(value); return this; }
        public Builder encryptResponses(boolean value) { this.encryptResponses = value; return this; }
        public Builder excludedPaths(List<String> value) { this.excludedPaths = Objects.requireNonNull(value); return this; }
        /** JSON field that holds the JOSE string. Defaults to {@code encData}. */
        public Builder envelopeField(String value) { this.envelopeField = Objects.requireNonNull(value); return this; }
        public MleRestSettings build() { return new MleRestSettings(this); }
    }
}

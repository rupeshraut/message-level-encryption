package io.mle.rest;

import java.nio.charset.StandardCharsets;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The {@code {"encData": "<compact JOSE>"}} body. Parsed without a JSON library: a compact JOSE
 * string only holds base64url characters and dots, so a strict pattern is enough, and a body
 * with any other shape is treated as not protected.
 */
public final class JsonEnvelope {

    private final String field;
    private final Pattern pattern;

    public JsonEnvelope(String field) {
        if (!field.matches("[A-Za-z0-9_$-]+")) {
            throw new IllegalArgumentException("Unsupported envelope field name: " + field);
        }
        this.field = field;
        this.pattern = Pattern.compile("^\\s*\\{\\s*\"" + Pattern.quote(field)
                + "\"\\s*:\\s*\"([A-Za-z0-9_\\-.]+)\"\\s*}\\s*$");
    }

    public String field() { return field; }

    /** Builds the envelope body for a compact JOSE string. */
    public byte[] wrap(String jose) {
        return ("{\"" + field + "\":\"" + jose + "\"}").getBytes(StandardCharsets.UTF_8);
    }

    /** The JOSE string if {@code body} is exactly one envelope object, otherwise empty. */
    public Optional<String> unwrap(byte[] body) {
        if (body == null || body.length == 0 || body.length > 64 * 1024 * 1024) return Optional.empty();
        Matcher m = pattern.matcher(new String(body, StandardCharsets.UTF_8));
        return m.matches() ? Optional.of(m.group(1)) : Optional.empty();
    }
}

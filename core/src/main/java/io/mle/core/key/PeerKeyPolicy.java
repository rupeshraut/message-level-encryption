package io.mle.core.key;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.util.Base64;
import com.nimbusds.jose.util.X509CertUtils;
import java.security.GeneralSecurityException;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Date;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Checks partner (peer) public keys before they are trusted, so trust does not rest on write access to
 * the key store alone (a Vault path, a JWKS file). Every check is optional:
 *
 * <ul>
 *   <li><b>Pins</b>: the RFC 7638 SHA-256 thumbprint each kid must have, kept in application config
 *       (reviewed in git), apart from the keys themselves. A swapped key no longer matches. With pins
 *       configured, a kid without a pin is rejected.</li>
 *   <li><b>Certificate chain</b>: the key must carry an {@code x5c} chain that validates (PKIX) to one of
 *       the trust anchors, for example the Venafi issuing CA, and its leaf certificate must hold the same
 *       public key. Revocation is not checked.</li>
 *   <li><b>Validity</b>: always on. A key whose leaf certificate or JWK {@code exp} has passed, or whose
 *       {@code nbf} has not come, is rejected at the time of use.</li>
 * </ul>
 *
 * <pre>{@code
 * PeerKeyPolicy.builder()
 *     .pin("payments-sig-2026q4", "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs")
 *     .trustAnchors(List.of(venafiCa))
 *     .build();
 * }</pre>
 */
public final class PeerKeyPolicy {

    private static final PeerKeyPolicy VALIDITY_ONLY = builder().build();

    private final Map<String, String> pins;
    private final Set<TrustAnchor> anchors;
    private final Clock clock;

    private PeerKeyPolicy(Builder b) {
        this.pins = Map.copyOf(b.pins);
        this.anchors = Set.copyOf(b.anchors);
        this.clock = b.clock;
    }

    /** No pins and no chain check; only validity dates. The default. */
    public static PeerKeyPolicy validityOnly() {
        return VALIDITY_ONLY;
    }

    public static Builder builder() {
        return new Builder();
    }

    /**
     * Static checks (pin, chain), done once when a key set is loaded.
     *
     * @return why the key is not trusted, or {@code null} when it passes
     */
    String rejectOnLoad(JWK key) {
        if (!pins.isEmpty()) {
            String pin = key.getKeyID() == null ? null : pins.get(key.getKeyID());
            if (pin == null) {
                return "kid '" + key.getKeyID() + "' has no pinned thumbprint";
            }
            String actual;
            try {
                actual = key.computeThumbprint().toString();
            } catch (JOSEException e) {
                return "thumbprint cannot be computed: " + e.getMessage();
            }
            if (!pin.equals(actual)) {
                return "thumbprint " + actual + " does not match the pinned " + pin;
            }
        }
        if (!anchors.isEmpty()) {
            List<X509Certificate> chain = chain(key);
            if (chain.isEmpty()) {
                return "no x5c certificate chain, but trust anchors are configured";
            }
            if (!chain.get(0).getPublicKey().equals(publicKey(key))) {
                return "x5c leaf certificate holds another public key";
            }
            try {
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                PKIXParameters params = new PKIXParameters(anchors);
                params.setRevocationEnabled(false);
                params.setDate(Date.from(clock.instant()));
                CertPathValidator.getInstance("PKIX").validate(cf.generateCertPath(chain), params);
            } catch (GeneralSecurityException e) {
                return "x5c chain does not validate to a trust anchor: " + e.getMessage();
            }
        }
        return null;
    }

    /**
     * Date checks, done on every use since time passes after loading.
     *
     * @return why the key is not trusted now, or {@code null}
     */
    String rejectNow(JWK key) {
        Instant now = clock.instant();
        if (key.getExpirationTime() != null && now.isAfter(key.getExpirationTime().toInstant())) {
            return "expired at " + key.getExpirationTime().toInstant() + " (exp)";
        }
        if (key.getNotBeforeTime() != null && now.isBefore(key.getNotBeforeTime().toInstant())) {
            return "not valid before " + key.getNotBeforeTime().toInstant() + " (nbf)";
        }
        List<X509Certificate> chain = chain(key);
        if (!chain.isEmpty()) {
            X509Certificate leaf = chain.get(0);
            if (now.isAfter(leaf.getNotAfter().toInstant())) {
                return "certificate expired at " + leaf.getNotAfter().toInstant();
            }
            if (now.isBefore(leaf.getNotBefore().toInstant())) {
                return "certificate not valid before " + leaf.getNotBefore().toInstant();
            }
        }
        return null;
    }

    private static List<X509Certificate> chain(JWK key) {
        List<Base64> x5c = key.getX509CertChain();
        if (x5c == null) {
            return List.of();
        }
        List<X509Certificate> out = new ArrayList<>();
        for (Base64 b : x5c) {
            X509Certificate cert = X509CertUtils.parse(b.decode());
            if (cert == null) {
                return List.of();
            }
            out.add(cert);
        }
        return out;
    }

    private static Object publicKey(JWK key) {
        try {
            return switch (key.getKeyType().getValue()) {
                case "RSA" -> key.toRSAKey().toPublicKey();
                case "EC" -> key.toECKey().toPublicKey();
                default -> null;
            };
        } catch (JOSEException e) {
            return null;
        }
    }

    public static final class Builder {
        private final Map<String, String> pins = new LinkedHashMap<>();
        private final Set<TrustAnchor> anchors = new HashSet<>();
        private Clock clock = Clock.systemUTC();

        private Builder() {
        }

        /** Pins {@code kid} to a base64url SHA-256 JWK thumbprint (RFC 7638), as {@code mle-keytool} prints it. */
        public Builder pin(String kid, String thumbprint) {
            pins.put(Objects.requireNonNull(kid, "kid").trim(), Objects.requireNonNull(thumbprint, "thumbprint").trim());
            return this;
        }

        public Builder pins(Map<String, String> pins) {
            pins.forEach(this::pin);
            return this;
        }

        /** CA certificates that partner key chains ({@code x5c}) must validate to. */
        public Builder trustAnchors(Collection<X509Certificate> certificates) {
            certificates.forEach(c -> anchors.add(new TrustAnchor(c, null)));
            return this;
        }

        public Builder clock(Clock clock) {
            this.clock = Objects.requireNonNull(clock, "clock");
            return this;
        }

        public PeerKeyPolicy build() {
            return new PeerKeyPolicy(this);
        }
    }
}

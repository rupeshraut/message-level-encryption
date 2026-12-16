package io.mle.core.key;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.Base64;
import io.mle.core.MleException;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.List;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;

class PeerKeyPolicyTest {

    static final Instant NOW = Instant.parse("2026-12-16T12:00:00Z");

    @Test
    void pinnedThumbprintMustMatch() throws Exception {
        RSAKey real = rsa("partner-sig-t1");
        RSAKey swapped = rsa("partner-sig-t1"); // same kid, attacker's key
        PeerKeyPolicy policy = PeerKeyPolicy.builder().pin("partner-sig-t1", real.computeThumbprint().toString()).build();

        assertThat(provider(real, policy).verificationKey(header("partner-sig-t1"))).isEqualTo(real.toPublicJWK());
        assertThatThrownBy(() -> provider(swapped, policy).verificationKey(header("partner-sig-t1")))
                .isInstanceOf(MleException.class).hasMessageContaining("does not match the pinned");
    }

    @Test
    void unpinnedKidIsRejectedOncePinsAreConfigured() throws Exception {
        RSAKey other = rsa("other-sig-t1");
        PeerKeyPolicy policy = PeerKeyPolicy.builder().pin("partner-sig-t1", "x").build();
        assertThatThrownBy(() -> provider(other, policy).verificationKey(header("other-sig-t1")))
                .isInstanceOf(MleException.class).hasMessageContaining("no pinned thumbprint");
    }

    @Test
    void chainMustValidateToTrustAnchorAndLeafMustNotBeExpired() throws Exception {
        KeyPair ca = keyPair();
        X509Certificate caCert = cert("CN=Test CA", ca.getPublic(), "CN=Test CA", ca.getPrivate(), NOW.minus(Duration.ofDays(10)), NOW.plus(Duration.ofDays(3650)), true);
        KeyPair leafKeys = keyPair();
        X509Certificate leaf = cert("CN=partner-sig-t1", leafKeys.getPublic(), "CN=Test CA", ca.getPrivate(), NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(30)), false);
        RSAKey jwk = new RSAKey.Builder((java.security.interfaces.RSAPublicKey) leafKeys.getPublic()).keyID("partner-sig-t1")
                .keyUse(KeyUse.SIGNATURE).x509CertChain(List.of(Base64.encode(leaf.getEncoded()), Base64.encode(caCert.getEncoded()))).build();

        PeerKeyPolicy trusting = PeerKeyPolicy.builder().trustAnchors(List.of(caCert)).clock(at(NOW)).build();
        assertThat(provider(jwk, trusting).verificationKey(header("partner-sig-t1")).getKeyID()).isEqualTo("partner-sig-t1");

        KeyPair otherCa = keyPair();
        X509Certificate otherCaCert = cert("CN=Other CA", otherCa.getPublic(), "CN=Other CA", otherCa.getPrivate(), NOW.minus(Duration.ofDays(10)), NOW.plus(Duration.ofDays(3650)), true);
        PeerKeyPolicy wrongAnchor = PeerKeyPolicy.builder().trustAnchors(List.of(otherCaCert)).clock(at(NOW)).build();
        assertThatThrownBy(() -> provider(jwk, wrongAnchor).verificationKey(header("partner-sig-t1")))
                .isInstanceOf(MleException.class).hasMessageContaining("does not validate");

        PeerKeyPolicy later = PeerKeyPolicy.builder().clock(at(NOW.plus(Duration.ofDays(60)))).build();
        assertThatThrownBy(() -> provider(jwk, later).verificationKey(header("partner-sig-t1")))
                .isInstanceOf(MleException.class).hasMessageContaining("certificate expired");
    }

    @Test
    void jwkExpIsEnforced() throws Exception {
        RSAKey expired = new RSAKeyGenerator(2048).keyID("p-sig").keyUse(KeyUse.SIGNATURE)
                .expirationTime(Date.from(NOW.minusSeconds(1))).generate();
        PeerKeyPolicy policy = PeerKeyPolicy.builder().clock(at(NOW)).build();
        assertThatThrownBy(() -> provider(expired, policy).verificationKey(header("p-sig")))
                .isInstanceOf(MleException.class).hasMessageContaining("expired");
    }

    private static KeyProvider provider(JWK peer, PeerKeyPolicy policy) {
        return JwkSetKeyProvider.builder().ownKeys(new JWKSet()).peerKeys(new JWKSet(peer.toPublicJWK()))
                .peerKeyPolicy(policy).build();
    }

    private static JWSHeader header(String kid) {
        return new JWSHeader.Builder(JWSAlgorithm.PS256).keyID(kid).build();
    }

    private static RSAKey rsa(String kid) throws Exception {
        return new RSAKeyGenerator(2048).keyID(kid).keyUse(KeyUse.SIGNATURE).generate();
    }

    private static Clock at(Instant t) {
        return Clock.fixed(t, ZoneOffset.UTC);
    }

    private static KeyPair keyPair() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        return g.generateKeyPair();
    }

    private static X509Certificate cert(String subject, PublicKey key, String issuer, PrivateKey issuerKey,
                                        Instant from, Instant to, boolean ca) throws Exception {
        var b = new JcaX509v3CertificateBuilder(new X500Name(issuer), BigInteger.valueOf(System.nanoTime()),
                Date.from(from), Date.from(to), new X500Name(subject), key);
        if (ca) {
            b.addExtension(org.bouncycastle.asn1.x509.Extension.basicConstraints, true,
                    new org.bouncycastle.asn1.x509.BasicConstraints(true));
        }
        return new JcaX509CertificateConverter().getCertificate(
                b.build(new JcaContentSignerBuilder("SHA256withRSA").build(issuerKey)));
    }
}

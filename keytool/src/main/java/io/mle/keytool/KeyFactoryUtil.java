package io.mle.keytool;

import com.nimbusds.jose.Algorithm;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.security.cert.Certificate;
import com.nimbusds.jose.util.Base64;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** Key generation, self-signed certificates, PEM handling and JWK conversion. */
final class KeyFactoryUtil {

    enum Family { RSA, EC }

    private static final SecureRandom RANDOM = new SecureRandom();

    private KeyFactoryUtil() {
    }

    static KeyPair generate(Family family) {
        try {
            if (family == Family.RSA) {
                KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
                g.initialize(3072, RANDOM);
                return g.generateKeyPair();
            }
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"), RANDOM);
            return g.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException("Key generation failed: " + e.getMessage(), e);
        }
    }

    /** Self-signed end-entity certificate with CN=kid and the key usage that matches the JWK use. */
    static X509Certificate selfSigned(KeyPair pair, String kid, KeyUse use, Family family, Duration validity) {
        Instant now = Instant.now();
        X500Name name = new X500Name("CN=" + kid);
        int usage = use == KeyUse.SIGNATURE ? KeyUsage.digitalSignature
                : family == Family.RSA ? KeyUsage.keyEncipherment : KeyUsage.keyAgreement;
        try {
            X509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(name, new BigInteger(127, RANDOM),
                    Date.from(now.minusSeconds(60)), Date.from(now.plus(validity)), name, pair.getPublic())
                    .addExtension(Extension.keyUsage, true, new KeyUsage(usage))
                    .addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
            String sigAlg = family == Family.RSA ? "SHA256withRSA" : "SHA256withECDSA";
            return new JcaX509CertificateConverter()
                    .getCertificate(b.build(new JcaContentSignerBuilder(sigAlg).build(pair.getPrivate())));
        } catch (IOException | OperatorCreationException | CertificateException e) {
            throw new IllegalStateException("Certificate creation failed: " + e.getMessage(), e);
        }
    }

    /** Builds a JWK (with x5c, x5t#S256, kid, use, alg) from a certificate and optional private key. */
    static JWK toJwk(X509Certificate cert, PrivateKey privateKey, String kid, KeyUse use) {
        return toJwk(List.of(cert), privateKey, kid, use);
    }

    /** Like {@link #toJwk(X509Certificate, PrivateKey, String, KeyUse)} with the whole chain in x5c. */
    static JWK toJwk(List<X509Certificate> chain, PrivateKey privateKey, String kid, KeyUse use) {
        X509Certificate cert = chain.get(0);
        List<Base64> x5c = new ArrayList<>();
        try {
            for (X509Certificate c : chain) {
                x5c.add(Base64.encode(c.getEncoded()));
            }
        } catch (java.security.cert.CertificateEncodingException e) {
            throw new IllegalArgumentException(e.getMessage(), e);
        }
        try {
            JWK fromCert = JWK.parse(cert);
            if (fromCert instanceof RSAKey rsa) {
                RSAKey.Builder b = new RSAKey.Builder(rsa).x509CertChain(x5c).keyID(kid).keyUse(use).algorithm(defaultAlg(fromCert, use));
                if (privateKey != null) {
                    b.privateKey((RSAPrivateKey) privateKey);
                }
                return b.build();
            }
            if (fromCert instanceof ECKey ec) {
                ECKey.Builder b = new ECKey.Builder(ec).x509CertChain(x5c).keyID(kid).keyUse(use).algorithm(defaultAlg(fromCert, use));
                if (privateKey != null) {
                    b.privateKey((ECPrivateKey) privateKey);
                }
                return b.build();
            }
            throw new IllegalArgumentException("Unsupported key type " + fromCert.getKeyType());
        } catch (JOSEException e) {
            throw new IllegalArgumentException("Cannot read certificate key: " + e.getMessage(), e);
        }
    }

    /**
     * Builds a public JWK (kid, use, alg, no x5c) from a bare public key. Accepts RSA of at least 2048 bits
     * and EC P-256 only, the key types the library's default algorithms use.
     */
    static JWK toJwk(PublicKey publicKey, String kid, KeyUse use) {
        if (publicKey instanceof RSAPublicKey rsa) {
            int bits = rsa.getModulus().bitLength();
            if (bits < 2048) {
                throw new IllegalArgumentException("RSA key is " + bits + " bits; at least 2048 are required");
            }
            RSAKey key = new RSAKey.Builder(rsa).keyID(kid).keyUse(use).build();
            return new RSAKey.Builder(key).algorithm(defaultAlg(key, use)).build();
        }
        if (publicKey instanceof ECPublicKey ec) {
            Curve curve = Curve.forECParameterSpec(ec.getParams());
            if (!Curve.P_256.equals(curve)) {
                throw new IllegalArgumentException("EC key is on curve " + (curve == null ? "unknown" : curve.getName())
                        + "; only P-256 is supported");
            }
            ECKey key = new ECKey.Builder(Curve.P_256, ec).keyID(kid).keyUse(use).build();
            return new ECKey.Builder(key).algorithm(defaultAlg(key, use)).build();
        }
        throw new IllegalArgumentException("Unsupported public key type " + publicKey.getAlgorithm()
                + "; only RSA and EC P-256 are supported");
    }

    /** Reads a PEM public key: SubjectPublicKeyInfo ("PUBLIC KEY") or PKCS#1 ("RSA PUBLIC KEY"). */
    static PublicKey readPublicKey(String pem) {
        try (PEMParser parser = new PEMParser(new StringReader(pem))) {
            Object o = parser.readObject();
            if (o instanceof SubjectPublicKeyInfo info) {
                return new JcaPEMKeyConverter().getPublicKey(info);
            }
            if (o == null) {
                throw new IllegalArgumentException("No PEM public key found (expected -----BEGIN PUBLIC KEY-----)");
            }
            throw new IllegalArgumentException("Expected a PEM public key but found " + o.getClass().getSimpleName()
                    + (o instanceof PEMKeyPair || o instanceof PrivateKeyInfo
                            ? "; this is a PRIVATE key, ask the partner for the public key only" : "")
                    + (o instanceof org.bouncycastle.cert.X509CertificateHolder ? "; use --cert for certificates" : ""));
        } catch (IOException e) {
            throw new IllegalArgumentException("Cannot read PEM public key: " + e.getMessage(), e);
        }
    }

    static Algorithm defaultAlg(JWK key, KeyUse use) {
        boolean rsa = key instanceof RSAKey;
        if (use == KeyUse.SIGNATURE) {
            return rsa ? JWSAlgorithm.PS256 : JWSAlgorithm.ES256;
        }
        return rsa ? JWEAlgorithm.RSA_OAEP_256 : JWEAlgorithm.ECDH_ES_A256KW;
    }

    /** PKCS#10 CSR with CN=kid and a critical keyUsage extension request matching the JWK use. */
    static PKCS10CertificationRequest csr(KeyPair pair, String kid, KeyUse use, Family family, String subjectSuffix) {
        int usage = use == KeyUse.SIGNATURE ? KeyUsage.digitalSignature
                : family == Family.RSA ? KeyUsage.keyEncipherment : KeyUsage.keyAgreement;
        String subject = "CN=" + kid + (subjectSuffix == null || subjectSuffix.isBlank() ? "" : "," + subjectSuffix);
        try {
            ExtensionsGenerator ext = new ExtensionsGenerator();
            ext.addExtension(Extension.keyUsage, true, new KeyUsage(usage));
            ext.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
            String sigAlg = family == Family.RSA ? "SHA256withRSA" : "SHA256withECDSA";
            return new JcaPKCS10CertificationRequestBuilder(new X500Name(subject), pair.getPublic())
                    .addAttribute(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest, ext.generate())
                    .build(new JcaContentSignerBuilder(sigAlg).build(pair.getPrivate()));
        } catch (IOException | OperatorCreationException e) {
            throw new IllegalStateException("CSR creation failed: " + e.getMessage(), e);
        }
    }

    /** True if {@code privateKey} belongs to the certificate's public key (sign-and-verify check). */
    static boolean matches(PrivateKey privateKey, X509Certificate cert) {
        String alg = "RSA".equals(privateKey.getAlgorithm()) ? "SHA256withRSA" : "SHA256withECDSA";
        try {
            byte[] probe = "mle-keytool-key-match".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            java.security.Signature s = java.security.Signature.getInstance(alg);
            s.initSign(privateKey);
            s.update(probe);
            byte[] sig = s.sign();
            java.security.Signature v = java.security.Signature.getInstance(alg);
            v.initVerify(cert.getPublicKey());
            v.update(probe);
            return v.verify(sig);
        } catch (java.security.GeneralSecurityException e) {
            return false;
        }
    }

    /** Reads one or more PEM certificates (leaf first, then intermediates). */
    static List<X509Certificate> readCertificates(String pem) {
        try {
            List<X509Certificate> certs = new ArrayList<>();
            for (Certificate c : CertificateFactory.getInstance("X.509")
                    .generateCertificates(new java.io.ByteArrayInputStream(pem.getBytes(java.nio.charset.StandardCharsets.US_ASCII)))) {
                certs.add((X509Certificate) c);
            }
            if (certs.isEmpty()) {
                throw new IllegalArgumentException("No certificate found in PEM");
            }
            return certs;
        } catch (CertificateException e) {
            throw new IllegalArgumentException("Not a PEM X.509 certificate: " + e.getMessage(), e);
        }
    }

    static X509Certificate readCertificate(String pem) {
        try {
            return (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new java.io.ByteArrayInputStream(pem.getBytes(java.nio.charset.StandardCharsets.US_ASCII)));
        } catch (CertificateException e) {
            throw new IllegalArgumentException("Not a PEM X.509 certificate: " + e.getMessage(), e);
        }
    }

    /** Reads a PEM private key: PKCS#8 ("PRIVATE KEY"), PKCS#1 ("RSA PRIVATE KEY") or SEC1 ("EC PRIVATE KEY"). */
    static PrivateKey readPrivateKey(String pem) {
        try (PEMParser parser = new PEMParser(new StringReader(pem))) {
            Object o = parser.readObject();
            JcaPEMKeyConverter conv = new JcaPEMKeyConverter();
            if (o instanceof PEMKeyPair kp) {
                return conv.getPrivateKey(kp.getPrivateKeyInfo());
            }
            if (o instanceof PrivateKeyInfo info) {
                return conv.getPrivateKey(info);
            }
            throw new IllegalArgumentException("No unencrypted private key found in PEM"
                    + (o == null ? "" : " (found " + o.getClass().getSimpleName() + "; encrypted keys are not supported, decrypt with openssl first)"));
        } catch (IOException e) {
            throw new IllegalArgumentException("Cannot read PEM private key: " + e.getMessage(), e);
        }
    }

    /** Unencrypted PKCS#8 PEM ("BEGIN PRIVATE KEY"), readable by openssl, Java and vcert. */
    static String privateKeyPem(PrivateKey key) {
        try {
            return toPem(new org.bouncycastle.openssl.jcajce.JcaPKCS8Generator(key, null).generate());
        } catch (org.bouncycastle.util.io.pem.PemGenerationException e) {
            throw new IllegalStateException(e);
        }
    }

    static String toPem(Object o) {
        StringWriter w = new StringWriter();
        try (JcaPEMWriter pw = new JcaPEMWriter(w)) {
            pw.writeObject(o);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        return w.toString();
    }
}

package io.mle.keytool;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import io.mle.core.PayloadProtector;
import io.mle.core.key.KeyProviders;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.io.StringReader;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class MleKeytoolTest {

    @TempDir
    Path dir;

    private final ByteArrayOutputStream outBytes = new ByteArrayOutputStream();
    private final ByteArrayOutputStream errBytes = new ByteArrayOutputStream();

    private static KeyPair caKeys;
    private static X509Certificate caCert;

    @BeforeAll
    static void fakeCa() {
        caKeys = KeyFactoryUtil.generate(KeyFactoryUtil.Family.RSA);
        caCert = KeyFactoryUtil.selfSigned(caKeys, "Test Issuing CA", KeyUse.SIGNATURE, KeyFactoryUtil.Family.RSA,
                Duration.ofDays(30));
    }

    private int run(String... args) {
        return new MleKeytool(new PrintStream(outBytes, true, UTF_8), new PrintStream(errBytes, true, UTF_8)).run(args);
    }

    /** Plays the CA / Venafi: signs a CSR, copying the requested extensions, writes cert and chain. */
    private void sign(Path folder, String kid) throws Exception {
        PKCS10CertificationRequest csr;
        try (PEMParser p = new PEMParser(new StringReader(Files.readString(folder.resolve(kid + ".csr"))))) {
            csr = (PKCS10CertificationRequest) p.readObject();
        }
        JcaPKCS10CertificationRequest req = new JcaPKCS10CertificationRequest(csr);
        Instant now = Instant.now();
        X509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(
                new JcaX509CertificateHolder(caCert).getSubject(), BigInteger.valueOf(now.toEpochMilli()),
                Date.from(now.minusSeconds(60)), Date.from(now.plus(Duration.ofDays(365))), req.getSubject(),
                req.getPublicKey());
        Extensions ext = Extensions.getInstance(
                csr.getAttributes(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest)[0].getAttrValues().getObjectAt(0));
        for (var oid : ext.getExtensionOIDs()) {
            b.addExtension(ext.getExtension(oid));
        }
        String alg = "RSA".equals(req.getPublicKey().getAlgorithm()) ? "SHA256withRSA" : "SHA256withRSA";
        X509Certificate cert = new JcaX509CertificateConverter()
                .getCertificate(b.build(new JcaContentSignerBuilder(alg).build(caKeys.getPrivate())));
        Files.writeString(folder.resolve(kid + "-cert.pem"), KeyFactoryUtil.toPem(cert));
        Files.writeString(folder.resolve(kid + "-chain.pem"), KeyFactoryUtil.toPem(caCert));
    }

    private void csrRoute(String app, Path folder, String... extra) throws Exception {
        String[] base = {"csr", "--app", app, "--suffix", "2026q4", "--out", folder.toString()};
        String[] args = java.util.stream.Stream.concat(java.util.Arrays.stream(base), java.util.Arrays.stream(extra))
                .toArray(String[]::new);
        assertThat(run(args)).as(errBytes.toString(UTF_8)).isZero();
        sign(folder, app + "-sig-2026q4");
        sign(folder, app + "-enc-2026q4");
        assertThat(run("complete", "--app", app, "--suffix", "2026q4", "--dir", folder.toString()))
                .as(errBytes.toString(UTF_8)).isZero();
    }

    @Test
    void csrRouteProducesKeysTwoAppsCanUse() throws Exception {
        Path orders = Files.createDirectories(dir.resolve("orders"));
        Path payments = Files.createDirectories(dir.resolve("payments"));
        csrRoute("orders", orders);
        csrRoute("payments", payments);

        String csr = Files.readString(orders.resolve("orders-enc-2026q4.csr"));
        assertThat(csr).startsWith("-----BEGIN CERTIFICATE REQUEST-----");
        assertThat(Files.getPosixFilePermissions(orders.resolve("orders-enc-2026q4-key.pem")))
                .containsExactlyInAnyOrder(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);

        JWKSet own = JWKSet.parse(Files.readString(orders.resolve("orders-own.jwks.json")));
        JWK sig = own.getKeyByKeyId("orders-sig-2026q4");
        JWK enc = own.getKeyByKeyId("orders-enc-2026q4");
        assertThat(sig.isPrivate()).isTrue();
        assertThat(sig.getAlgorithm()).isEqualTo(JWSAlgorithm.PS256);
        assertThat(enc.getAlgorithm()).isEqualTo(JWEAlgorithm.RSA_OAEP_256);
        assertThat(enc.getX509CertChain()).hasSize(2); // leaf + CA from chain file
        assertThat(JWKSet.parse(Files.readString(orders.resolve("orders-public.jwks.json"))).getKeys())
                .noneMatch(JWK::isPrivate);

        PayloadProtector ordersSide = PayloadProtector.builder().keyProvider(KeyProviders.fromJwksFiles(
                orders.resolve("orders-own.jwks.json"), payments.resolve("payments-public.jwks.json"))).build();
        PayloadProtector paymentsSide = PayloadProtector.builder().keyProvider(KeyProviders.fromJwksFiles(
                payments.resolve("payments-own.jwks.json"), orders.resolve("orders-public.jwks.json"))).build();

        String jose = ordersSide.protect("order 42".getBytes(UTF_8));
        assertThat(JWEObject.parse(jose).getHeader().getKeyID()).isEqualTo("payments-enc-2026q4");
        assertThat(paymentsSide.unprotectWithHeaders(jose).signerKeyId()).isEqualTo("orders-sig-2026q4");
    }

    @Test
    void ecCsrRoute() throws Exception {
        csrRoute("orders", dir, "--ec");
        JWKSet own = JWKSet.parse(Files.readString(dir.resolve("orders-own.jwks.json")));
        assertThat(own.getKeyByKeyId("orders-sig-2026q4").getAlgorithm()).isEqualTo(JWSAlgorithm.ES256);
        PayloadProtector loop = PayloadProtector.builder().keyProvider(KeyProviders.fromJwksFiles(
                dir.resolve("orders-own.jwks.json"), dir.resolve("orders-public.jwks.json"))).build();
        assertThat(loop.unprotect(loop.protect("x".getBytes(UTF_8)))).isEqualTo("x".getBytes(UTF_8));
    }

    @Test
    void completeRejectsCertificateForAnotherKey() throws Exception {
        assertThat(run("csr", "--app", "orders", "--suffix", "q", "--out", dir.toString())).isZero();
        sign(dir, "orders-sig-q");
        sign(dir, "orders-enc-q");
        Files.copy(dir.resolve("orders-enc-q-cert.pem"), dir.resolve("orders-sig-q-cert.pem"),
                java.nio.file.StandardCopyOption.REPLACE_EXISTING);

        assertThat(run("complete", "--app", "orders", "--suffix", "q", "--dir", dir.toString())).isEqualTo(2);
        assertThat(errBytes.toString(UTF_8)).contains("does not match");
        assertThat(dir.resolve("orders-own.jwks.json")).doesNotExist();
    }

    @Test
    void csrDoesNotOverwriteKeysWithoutForce() {
        assertThat(run("csr", "--app", "orders", "--suffix", "q", "--out", dir.toString())).isZero();
        assertThat(run("csr", "--app", "orders", "--suffix", "q", "--out", dir.toString())).isEqualTo(2);
        assertThat(run("csr", "--app", "orders", "--suffix", "q", "--out", dir.toString(), "--force")).isZero();
    }

    @Test
    void completeWritesPkcs12WithAliasKid() throws Exception {
        assertThat(run("csr", "--app", "orders", "--suffix", "q", "--out", dir.toString())).isZero();
        sign(dir, "orders-sig-q");
        sign(dir, "orders-enc-q");
        assertThat(run("complete", "--app", "orders", "--suffix", "q", "--dir", dir.toString(),
                "--p12", "--password", "pw")).isZero();

        java.security.KeyStore ks = java.security.KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(dir.resolve("orders-enc-q.p12"))) {
            ks.load(in, "pw".toCharArray());
        }
        assertThat(java.util.Collections.list(ks.aliases())).containsExactly("orders-enc-q");
        assertThat(ks.getCertificateChain("orders-enc-q")).hasSize(2);
    }

    @Test
    void importPartnerCertificateIntoPeerJwks() throws Exception {
        Path partner = Files.createDirectories(dir.resolve("partner"));
        csrRoute("payments", partner);
        Path peer = dir.resolve("peer.jwks.json");

        assertThat(run("import", "--use", "enc", "--cert", partner.resolve("payments-enc-2026q4-cert.pem").toString(),
                "--public-jwks", peer.toString())).isZero();
        assertThat(run("import", "--use", "sig", "--cert", partner.resolve("payments-sig-2026q4-cert.pem").toString(),
                "--public-jwks", peer.toString())).isZero();

        JWKSet set = JWKSet.parse(Files.readString(peer));
        assertThat(set.getKeys()).extracting(JWK::getKeyID)
                .containsExactlyInAnyOrder("payments-enc-2026q4", "payments-sig-2026q4");
        assertThat(set.getKeys()).noneMatch(JWK::isPrivate);
    }

    @Test
    void importExistingPkcs12() throws Exception {
        assertThat(run("generate", "--self-signed", "--app", "legacy", "--suffix", "v1", "--out", dir.toString(),
                "--p12", "--password", "pw")).isZero();
        Path own = dir.resolve("imported-own.jwks.json");
        Path pub = dir.resolve("imported-public.jwks.json");

        assertThat(run("import", "--use", "sig", "--p12", dir.resolve("legacy-sig-v1.p12").toString(),
                "--password", "pw", "--own-jwks", own.toString(), "--public-jwks", pub.toString())).isZero();

        JWK k = JWKSet.parse(Files.readString(own)).getKeyByKeyId("legacy-sig-v1");
        assertThat(k.isPrivate()).isTrue();
        assertThat(k.getKeyUse()).isEqualTo(KeyUse.SIGNATURE);
    }

    @Test
    void importPemKeyAndCertificate() throws Exception {
        assertThat(run("csr", "--app", "orders", "--suffix", "q", "--out", dir.toString())).isZero();
        sign(dir, "orders-enc-q");
        Path own = dir.resolve("own.jwks.json");

        assertThat(run("import", "--use", "enc", "--cert", dir.resolve("orders-enc-q-cert.pem").toString(),
                "--key", dir.resolve("orders-enc-q-key.pem").toString(),
                "--own-jwks", own.toString(), "--public-jwks", dir.resolve("pub.json").toString())).isZero();

        assertThat(JWKSet.parse(Files.readString(own)).getKeyByKeyId("orders-enc-q").isPrivate()).isTrue();
    }

    /** Writes the public key of APP-USE-SUFFIX's certificate as a bare "BEGIN PUBLIC KEY" PEM, as a partner would send it. */
    private Path barePublicKey(Path folder, String kid) throws Exception {
        X509Certificate cert = KeyFactoryUtil.readCertificate(Files.readString(folder.resolve(kid + "-cert.pem")));
        Path pem = folder.resolve(kid + "-pub.pem");
        Files.writeString(pem, KeyFactoryUtil.toPem(cert.getPublicKey()));
        return pem;
    }

    private void importBareKeys(Path partner, String partnerApp, Path peer) throws Exception {
        for (String use : new String[] {"sig", "enc"}) {
            String kid = partnerApp + "-" + use + "-2026q4";
            assertThat(run("import", "--use", use, "--public-key", barePublicKey(partner, kid).toString(),
                    "--kid", kid, "--public-jwks", peer.toString())).as(errBytes.toString(UTF_8)).isZero();
        }
    }

    private void bareKeyRoundTrip(String... ec) throws Exception {
        Path orders = Files.createDirectories(dir.resolve("orders"));
        Path payments = Files.createDirectories(dir.resolve("payments"));
        csrRoute("orders", orders, ec);
        csrRoute("payments", payments, ec);
        Path ordersPeer = orders.resolve("peer.jwks.json");
        Path paymentsPeer = payments.resolve("peer.jwks.json");
        importBareKeys(payments, "payments", ordersPeer);
        importBareKeys(orders, "orders", paymentsPeer);

        JWKSet peer = JWKSet.parse(Files.readString(ordersPeer));
        assertThat(peer.getKeys()).extracting(JWK::getKeyID)
                .containsExactlyInAnyOrder("payments-sig-2026q4", "payments-enc-2026q4");
        assertThat(peer.getKeys()).noneMatch(JWK::isPrivate).allMatch(k -> k.getX509CertChain() == null);
        // same key material as the certificate-based public JWKS the partner would otherwise have sent
        JWKSet fromCerts = JWKSet.parse(Files.readString(payments.resolve("payments-public.jwks.json")));
        for (JWK k : peer.getKeys()) {
            JWK expected = fromCerts.getKeyByKeyId(k.getKeyID());
            assertThat(k.computeThumbprint()).isEqualTo(expected.computeThumbprint());
            assertThat(k.getAlgorithm()).isEqualTo(expected.getAlgorithm());
            assertThat(k.getKeyUse()).isEqualTo(expected.getKeyUse());
        }

        PayloadProtector ordersSide = PayloadProtector.builder().keyProvider(KeyProviders.fromJwksFiles(
                orders.resolve("orders-own.jwks.json"), ordersPeer)).build();
        PayloadProtector paymentsSide = PayloadProtector.builder().keyProvider(KeyProviders.fromJwksFiles(
                payments.resolve("payments-own.jwks.json"), paymentsPeer)).build();
        String request = ordersSide.protect("order 42".getBytes(UTF_8));
        assertThat(JWEObject.parse(request).getHeader().getKeyID()).isEqualTo("payments-enc-2026q4");
        assertThat(paymentsSide.unprotectWithHeaders(request).signerKeyId()).isEqualTo("orders-sig-2026q4");
        String response = paymentsSide.protect("ok".getBytes(UTF_8));
        assertThat(ordersSide.unprotectWithHeaders(response).signerKeyId()).isEqualTo("payments-sig-2026q4");
    }

    @Test
    void importBareRsaPublicKeysFromPartner() throws Exception {
        bareKeyRoundTrip();
        String err = errBytes.toString(UTF_8);
        assertThat(err).contains("warning: payments-enc-2026q4 is a bare public key with no certificate",
                "thumbprint");
        assertThat(outBytes.toString(UTF_8)).contains("Added public payments-enc-2026q4", "alg=RSA-OAEP-256", "no x5c");
    }

    @Test
    void importBareEcPublicKeysFromPartner() throws Exception {
        bareKeyRoundTrip("--ec");
        JWK enc = JWKSet.parse(Files.readString(dir.resolve("orders/peer.jwks.json"))).getKeyByKeyId("payments-enc-2026q4");
        assertThat(enc.getAlgorithm()).isEqualTo(JWEAlgorithm.ECDH_ES_A256KW);
    }

    @Test
    void importBarePkcs1RsaPublicKey() throws Exception {
        KeyPair pair = KeyFactoryUtil.generate(KeyFactoryUtil.Family.RSA);
        byte[] pkcs1 = org.bouncycastle.asn1.x509.SubjectPublicKeyInfo.getInstance(pair.getPublic().getEncoded())
                .parsePublicKey().getEncoded();
        Path pem = dir.resolve("partner-pkcs1.pem");
        Files.writeString(pem, KeyFactoryUtil.toPem(new org.bouncycastle.util.io.pem.PemObject("RSA PUBLIC KEY", pkcs1)));
        Path peer = dir.resolve("peer.jwks.json");

        assertThat(run("import", "--use", "sig", "--public-key", pem.toString(), "--kid", "acme-sig-1",
                "--public-jwks", peer.toString())).as(errBytes.toString(UTF_8)).isZero();
        assertThat(JWKSet.parse(Files.readString(peer)).getKeyByKeyId("acme-sig-1").getAlgorithm())
                .isEqualTo(JWSAlgorithm.PS256);
    }

    @Test
    void importBarePublicKeyRejectsBadInput() throws Exception {
        Path peer = dir.resolve("peer.jwks.json");
        KeyPair rsa = KeyFactoryUtil.generate(KeyFactoryUtil.Family.RSA);
        Path good = dir.resolve("good.pem");
        Files.writeString(good, KeyFactoryUtil.toPem(rsa.getPublic()));

        // kid is required: there is no CN to read it from
        assertThat(run("import", "--use", "enc", "--public-key", good.toString(), "--public-jwks", peer.toString()))
                .isEqualTo(2);
        assertThat(errBytes.toString(UTF_8)).contains("--kid is required with --public-key");

        // public keys only go to the public JWKS
        assertThat(run("import", "--use", "enc", "--public-key", good.toString(), "--kid", "k",
                "--own-jwks", dir.resolve("own.json").toString(), "--public-jwks", peer.toString())).isEqualTo(2);

        // a private key sent by mistake
        Path priv = dir.resolve("priv.pem");
        Files.writeString(priv, KeyFactoryUtil.privateKeyPem(rsa.getPrivate()));
        assertThat(run("import", "--use", "enc", "--public-key", priv.toString(), "--kid", "k",
                "--public-jwks", peer.toString())).isEqualTo(2);
        assertThat(errBytes.toString(UTF_8)).contains("PRIVATE key");

        // weak RSA and unsupported curves
        java.security.KeyPairGenerator g = java.security.KeyPairGenerator.getInstance("RSA");
        g.initialize(1024);
        Path weak = dir.resolve("weak.pem");
        Files.writeString(weak, KeyFactoryUtil.toPem(g.generateKeyPair().getPublic()));
        assertThat(run("import", "--use", "enc", "--public-key", weak.toString(), "--kid", "k",
                "--public-jwks", peer.toString())).isEqualTo(2);
        assertThat(errBytes.toString(UTF_8)).contains("1024 bits");

        java.security.KeyPairGenerator ec = java.security.KeyPairGenerator.getInstance("EC");
        ec.initialize(new java.security.spec.ECGenParameterSpec("secp384r1"));
        Path p384 = dir.resolve("p384.pem");
        Files.writeString(p384, KeyFactoryUtil.toPem(ec.generateKeyPair().getPublic()));
        assertThat(run("import", "--use", "sig", "--public-key", p384.toString(), "--kid", "k",
                "--public-jwks", peer.toString())).isEqualTo(2);
        assertThat(errBytes.toString(UTF_8)).contains("only P-256 is supported");

        assertThat(peer).doesNotExist();
    }

    @Test
    void generateRequiresExplicitSelfSignedFlag() {
        assertThat(run("generate", "--app", "orders", "--out", dir.toString())).isEqualTo(2);
        assertThat(errBytes.toString(UTF_8)).contains("--self-signed");
    }

    @Test
    void helpAndUnknownCommand() {
        assertThat(run("help")).isZero();
        assertThat(outBytes.toString(UTF_8)).contains("csr", "complete", "import", "DEV/TEST ONLY");
        assertThat(run("bogus")).isEqualTo(2);
    }
}

package io.mle.keytool;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.text.ParseException;
import java.time.Duration;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * mle-keytool: creates and imports the keys used by message level encryption, as JWKS.
 *
 * <pre>
 * mle-keytool generate --app orders [--suffix 2026q4] [--ec] [--days 365] [--out DIR] [--p12 --password PW]
 * mle-keytool import   --use sig|enc --cert CERT.pem [--key KEY.pem] [--kid KID] --own-jwks F --public-jwks F
 * mle-keytool import   --use sig|enc --p12 FILE.p12 --password PW [--alias A] [--kid KID] --own-jwks F --public-jwks F
 * mle-keytool import   --use sig|enc --public-key KEY.pem --kid KID --public-jwks F
 * </pre>
 */
public final class MleKeytool {

    private final PrintStream out;
    private final PrintStream err;

    MleKeytool(PrintStream out, PrintStream err) {
        this.out = out;
        this.err = err;
    }

    public static void main(String[] args) {
        System.exit(new MleKeytool(System.out, System.err).run(args));
    }

    int run(String... args) {
        if (args.length == 0 || args[0].equals("help") || args[0].equals("--help") || args[0].equals("-h")) {
            out.print(USAGE);
            return args.length == 0 ? 1 : 0;
        }
        try {
            Map<String, String> opts = parse(args);
            switch (args[0]) {
                case "csr" -> csr(opts);
                case "complete" -> complete(opts);
                case "import" -> importKey(opts);
                case "generate" -> generate(opts);
                default -> throw new IllegalArgumentException("Unknown command '" + args[0] + "'");
            }
            return 0;
        } catch (IllegalArgumentException | IllegalStateException e) {
            err.println("error: " + e.getMessage());
            err.println("Run 'mle-keytool help' for usage.");
            return 2;
        }
    }

    // --------------------------------------------------------------------- csr

    /** Step 1 of the CSR route: keys are generated here and never leave this machine. */
    private void csr(Map<String, String> o) {
        String app = require(o, "app");
        String suffix = o.getOrDefault("suffix", defaultSuffix());
        KeyFactoryUtil.Family family = o.containsKey("ec") ? KeyFactoryUtil.Family.EC : KeyFactoryUtil.Family.RSA;
        Path dir = Path.of(o.getOrDefault("out", "."));
        out.println();
        for (KeyUse use : List.of(KeyUse.SIGNATURE, KeyUse.ENCRYPTION)) {
            String kid = kid(app, use, suffix);
            Path keyFile = dir.resolve(kid + "-key.pem");
            if (Files.exists(keyFile) && !o.containsKey("force")) {
                throw new IllegalArgumentException(keyFile + " already exists; pass --force to replace it");
            }
            KeyPair pair = KeyFactoryUtil.generate(family);
            write(keyFile, KeyFactoryUtil.privateKeyPem(pair.getPrivate()), true);
            write(dir.resolve(kid + ".csr"),
                    KeyFactoryUtil.toPem(KeyFactoryUtil.csr(pair, kid, use, family, o.get("subject"))), false);
            out.println("PRIVATE  " + kid + "-key.pem   (stays here, never send it)");
            out.println("CSR      " + kid + ".csr       (submit to the CA / Venafi)");
        }
        out.println();
        out.println("Next: have both CSRs signed, save the results as <kid>-cert.pem in " + dir + ", e.g.");
        for (KeyUse use : List.of(KeyUse.SIGNATURE, KeyUse.ENCRYPTION)) {
            String kid = kid(app, use, suffix);
            out.println("  vcert enroll -u $VENAFI_URL -t $VENAFI_TOKEN -z \"<zone>\" --csr file:" + kid
                    + ".csr --cert-file " + kid + "-cert.pem --chain-file " + kid + "-chain.pem");
        }
        out.println("then run: mle-keytool complete --app " + app + " --suffix " + suffix + " --dir " + dir);
    }

    // ---------------------------------------------------------------- complete

    /** Step 2 of the CSR route: pair signed certificates with the local keys and write JWKS. */
    private void complete(Map<String, String> o) {
        String app = require(o, "app");
        String suffix = o.getOrDefault("suffix", defaultSuffix());
        Path dir = Path.of(o.getOrDefault("dir", "."));
        boolean p12 = o.containsKey("p12");
        char[] password = p12 ? password(o) : null;

        List<JWK> own = new ArrayList<>();
        for (KeyUse use : List.of(KeyUse.SIGNATURE, KeyUse.ENCRYPTION)) {
            String kid = kid(app, use, suffix);
            PrivateKey key = KeyFactoryUtil.readPrivateKey(read(dir.resolve(kid + "-key.pem")));
            List<X509Certificate> chain = new ArrayList<>(
                    KeyFactoryUtil.readCertificates(read(dir.resolve(kid + "-cert.pem"))));
            Path chainFile = dir.resolve(kid + "-chain.pem");
            if (Files.exists(chainFile)) {
                KeyFactoryUtil.readCertificates(read(chainFile)).stream()
                        .filter(c -> !chain.contains(c))
                        .forEach(chain::add);
            }
            checkCertificate(kid, key, chain.get(0), use);
            own.add(KeyFactoryUtil.toJwk(chain, key, kid, use));
            if (p12) {
                writePkcs12(dir.resolve(kid + ".p12"), kid, key, chain, password);
            }
        }
        JWKSet ownSet = new JWKSet(own);
        write(dir.resolve(app + "-own.jwks.json"), ownSet.toString(false), true);
        write(dir.resolve(app + "-public.jwks.json"), ownSet.toPublicJWKSet().toString(), false);
        summary(app, own, "CA-signed");
    }

    private void checkCertificate(String kid, PrivateKey key, X509Certificate cert, KeyUse use) {
        if (!KeyFactoryUtil.matches(key, cert)) {
            throw new IllegalArgumentException("Certificate for " + kid + " does not match " + kid
                    + "-key.pem; was the right CSR signed?");
        }
        try {
            cert.checkValidity();
        } catch (java.security.cert.CertificateException e) {
            throw new IllegalArgumentException("Certificate for " + kid + " is not valid now: " + e.getMessage(), e);
        }
        boolean[] ku = cert.getKeyUsage();
        if (ku != null) {
            boolean ok = use == KeyUse.SIGNATURE ? ku[0] : (ku[2] || ku[4]); // digitalSignature | keyEncipherment, keyAgreement
            if (!ok) {
                err.println("warning: certificate for " + kid + " lacks the expected key usage for '"
                        + use.identifier() + "'");
            }
        }
        long days = java.time.Duration.between(java.time.Instant.now(), cert.getNotAfter().toInstant()).toDays();
        if (days < 30) {
            err.println("warning: certificate for " + kid + " expires in " + days + " days");
        }
    }

    private void summary(String app, List<JWK> own, String kind) {
        out.println();
        out.println("Keys for '" + app + "' (" + kind + "):");
        for (JWK k : own) {
            out.printf("  %-28s use=%s alg=%s expires=%s%n", k.getKeyID(), k.getKeyUse().identifier(), k.getAlgorithm(),
                    k.getExpirationTime() != null ? k.getExpirationTime().toInstant() : notAfter(k));
        }
        out.println();
        out.println("PRIVATE  " + app + "-own.jwks.json  -> Vault field own-jwks. Never share it.");
        out.println("PUBLIC   " + app + "-public.jwks.json  -> give to partners for their peer-jwks.");
        out.println();
        out.println("Example:");
        out.println("  vault kv patch secret/mle/" + app + " own-jwks=@" + app + "-own.jwks.json");
        out.println("Then delete the local *-key.pem files once Vault has them.");
    }

    private static String notAfter(JWK k) {
        try {
            return k.getParsedX509CertChain() == null ? "?" : k.getParsedX509CertChain().get(0).getNotAfter().toInstant().toString();
        } catch (RuntimeException e) {
            return "?";
        }
    }

    // ---------------------------------------------------------------- generate

    /** Self-signed keys in one step. Only for local development and tests. */
    private void generate(Map<String, String> o) {
        if (!o.containsKey("self-signed")) {
            throw new IllegalArgumentException("generate makes self-signed keys for dev/test only; pass --self-signed, "
                    + "or use 'csr' + 'complete' for CA-signed keys");
        }
        err.println("warning: self-signed keys, for local development and tests only");
        String app = require(o, "app");
        String suffix = o.getOrDefault("suffix", defaultSuffix());
        KeyFactoryUtil.Family family = o.containsKey("ec") ? KeyFactoryUtil.Family.EC : KeyFactoryUtil.Family.RSA;
        Duration validity = Duration.ofDays(Long.parseLong(o.getOrDefault("days", "365")));
        Path dir = Path.of(o.getOrDefault("out", "."));
        boolean p12 = o.containsKey("p12");
        char[] password = p12 ? password(o) : null;

        List<JWK> own = new ArrayList<>();
        for (KeyUse use : List.of(KeyUse.SIGNATURE, KeyUse.ENCRYPTION)) {
            String kid = kid(app, use, suffix);
            KeyPair pair = KeyFactoryUtil.generate(family);
            X509Certificate cert = KeyFactoryUtil.selfSigned(pair, kid, use, family, validity);
            own.add(KeyFactoryUtil.toJwk(cert, pair.getPrivate(), kid, use));
            write(dir.resolve(kid + "-cert.pem"), KeyFactoryUtil.toPem(cert), false);
            if (p12) {
                writePkcs12(dir.resolve(kid + ".p12"), kid, pair.getPrivate(), List.of(cert), password);
            }
        }
        JWKSet ownSet = new JWKSet(own);
        write(dir.resolve(app + "-own.jwks.json"), ownSet.toString(false), true);
        write(dir.resolve(app + "-public.jwks.json"), ownSet.toPublicJWKSet().toString(), false);

        summary(app, own, "self-signed " + family + ", " + validity.toDays() + " days, DEV ONLY");
    }

    // ------------------------------------------------------------------ import

    private void importKey(Map<String, String> o) {
        KeyUse use = keyUse(require(o, "use"));
        Path ownPath = o.containsKey("own-jwks") ? Path.of(o.get("own-jwks")) : null;
        Path publicPath = Path.of(require(o, "public-jwks"));

        if (o.containsKey("public-key")) {
            importPublicKey(o, use, publicPath);
            return;
        }

        X509Certificate cert;
        List<X509Certificate> chain = null;
        PrivateKey key = null;
        String kid = o.get("kid");
        if (o.containsKey("p12")) {
            KeyStore ks = loadPkcs12(Path.of(o.get("p12")), password(o));
            String alias = o.containsKey("alias") ? o.get("alias") : singleAlias(ks);
            try {
                Certificate c = ks.getCertificate(alias);
                if (!(c instanceof X509Certificate x)) {
                    throw new IllegalArgumentException("No X.509 certificate under alias '" + alias + "'");
                }
                cert = x;
                Key k = ks.getKey(alias, password(o));
                if (k instanceof PrivateKey pk) {
                    key = pk;
                }
            } catch (java.security.GeneralSecurityException e) {
                throw new IllegalArgumentException("Cannot read alias '" + alias + "': " + e.getMessage(), e);
            }
            if (kid == null) {
                kid = alias;
            }
        } else {
            chain = KeyFactoryUtil.readCertificates(read(Path.of(require(o, "cert"))));
            cert = chain.get(0);
            if (o.containsKey("key")) {
                key = KeyFactoryUtil.readPrivateKey(read(Path.of(o.get("key"))));
            }
            if (kid == null) {
                kid = commonName(cert);
            }
        }

        if (key != null) {
            checkCertificate(kid, key, cert, use);
        }
        JWK jwk = chain != null ? KeyFactoryUtil.toJwk(chain, key, kid, use) : KeyFactoryUtil.toJwk(cert, key, kid, use);
        if (key != null) {
            if (ownPath == null) {
                throw new IllegalArgumentException("A private key was given; pass --own-jwks to store it");
            }
            write(ownPath, upsert(ownPath, jwk).toString(false), true);
            out.println("Added private " + kid + " to " + ownPath);
        }
        write(publicPath, upsert(publicPath, jwk.toPublicJWK()).toString(), false);
        out.println("Added public " + kid + " to " + publicPath + " (expires " + cert.getNotAfter().toInstant() + ")");
    }

    /**
     * A partner's bare public key (no certificate). Nothing vouches for it, so the kid must be given and the
     * user is told to confirm the thumbprint with the partner over a second channel.
     */
    private void importPublicKey(Map<String, String> o, KeyUse use, Path publicPath) {
        for (String other : List.of("cert", "p12", "key", "own-jwks")) {
            if (o.containsKey(other)) {
                throw new IllegalArgumentException("--public-key cannot be combined with --" + other
                        + "; it imports a partner's public key into --public-jwks only");
            }
        }
        String kid = o.get("kid");
        if (kid == null || kid.isBlank() || "true".equals(kid)) {
            throw new IllegalArgumentException("--kid is required with --public-key (there is no certificate CN to read); "
                    + "use the kid the partner puts in their JOSE headers");
        }
        JWK jwk = KeyFactoryUtil.toJwk(KeyFactoryUtil.readPublicKey(read(Path.of(require(o, "public-key")))), kid, use);
        String thumbprint;
        try {
            thumbprint = jwk.computeThumbprint().toString();
        } catch (com.nimbusds.jose.JOSEException e) {
            throw new IllegalStateException("Cannot compute thumbprint: " + e.getMessage(), e);
        }
        err.println("warning: " + kid + " is a bare public key with no certificate. No CA vouches that it belongs to "
                + "the partner, and it has no expiry date.");
        err.println("         Confirm this SHA-256 JWK thumbprint with the partner over a second channel (phone, "
                + "signed email) before you trust it:");
        err.println("         " + thumbprint);
        write(publicPath, upsert(publicPath, jwk).toString(), false);
        out.println("Added public " + kid + " to " + publicPath + " (" + jwk.getKeyType() + ", use="
                + use.identifier() + ", alg=" + jwk.getAlgorithm() + ", no x5c, thumbprint " + thumbprint + ")");
    }

    // ----------------------------------------------------------------- helpers

    private static JWKSet upsert(Path file, JWK key) {
        List<JWK> keys = new ArrayList<>();
        if (Files.exists(file)) {
            try {
                JWKSet.parse(Files.readString(file)).getKeys().stream()
                        .filter(k -> !key.getKeyID().equals(k.getKeyID()))
                        .forEach(keys::add);
            } catch (IOException | ParseException e) {
                throw new IllegalArgumentException("Cannot read existing JWKS " + file + ": " + e.getMessage(), e);
            }
        }
        keys.add(key);
        return new JWKSet(keys);
    }

    private static void writePkcs12(Path file, String alias, PrivateKey key, List<X509Certificate> chain, char[] password) {
        try {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(null, null);
            ks.setKeyEntry(alias, key, password, chain.toArray(new Certificate[0]));
            try (var os = Files.newOutputStream(createPrivate(file))) {
                ks.store(os, password);
            }
        } catch (Exception e) {
            throw new IllegalStateException("Cannot write " + file + ": " + e.getMessage(), e);
        }
    }

    private static KeyStore loadPkcs12(Path file, char[] password) {
        try (InputStream in = Files.newInputStream(file)) {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(in, password);
            return ks;
        } catch (Exception e) {
            throw new IllegalArgumentException("Cannot open " + file + ": " + e.getMessage(), e);
        }
    }

    private static String singleAlias(KeyStore ks) {
        try {
            List<String> aliases = Collections.list(ks.aliases());
            if (aliases.size() != 1) {
                throw new IllegalArgumentException("PKCS12 has " + aliases.size() + " entries " + aliases + "; pass --alias");
            }
            return aliases.get(0);
        } catch (java.security.KeyStoreException e) {
            throw new IllegalArgumentException(e.getMessage(), e);
        }
    }

    private static String commonName(X509Certificate cert) {
        for (String part : cert.getSubjectX500Principal().getName().split(",")) {
            if (part.trim().startsWith("CN=")) {
                return part.trim().substring(3);
            }
        }
        throw new IllegalArgumentException("Certificate has no CN; pass --kid");
    }

    private static void write(Path file, String content, boolean secret) {
        try {
            if (file.getParent() != null) {
                Files.createDirectories(file.getParent());
            }
            if (secret) {
                Files.writeString(createPrivate(file), content);
            } else {
                Files.writeString(file, content);
            }
        } catch (IOException e) {
            throw new IllegalStateException("Cannot write " + file + ": " + e.getMessage(), e);
        }
    }

    /**
     * Creates (or truncates) {@code file} so that it is owner-only from the first byte: a new file is
     * created with mode 0600, an existing one is switched to 0600 before anything is written to it.
     */
    private static Path createPrivate(Path file) throws IOException {
        if (!FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            return file;
        }
        var ownerOnly = PosixFilePermissions.fromString("rw-------");
        if (Files.exists(file)) {
            Files.setPosixFilePermissions(file, ownerOnly);
        } else {
            Files.createFile(file, PosixFilePermissions.asFileAttribute(ownerOnly));
        }
        return file;
    }

    private static String read(Path file) {
        try {
            return Files.readString(file);
        } catch (IOException e) {
            throw new IllegalArgumentException("Cannot read " + file + ": " + e.getMessage(), e);
        }
    }

    private char[] password(Map<String, String> o) {
        if (o.containsKey("password")) {
            err.println("warning: --password is visible in the process list and shell history; prefer MLE_P12_PASSWORD");
        }
        String pw = o.containsKey("password") ? o.get("password") : System.getenv("MLE_P12_PASSWORD");
        if (pw == null || pw.isEmpty()) {
            throw new IllegalArgumentException("PKCS12 needs --password or the MLE_P12_PASSWORD environment variable");
        }
        return pw.toCharArray();
    }

    private static KeyUse keyUse(String s) {
        return switch (s) {
            case "sig" -> KeyUse.SIGNATURE;
            case "enc" -> KeyUse.ENCRYPTION;
            default -> throw new IllegalArgumentException("--use must be sig or enc");
        };
    }

    private static String kid(String app, KeyUse use, String suffix) {
        return app + "-" + (use == KeyUse.SIGNATURE ? "sig" : "enc") + "-" + suffix;
    }

    private static String defaultSuffix() {
        LocalDate d = LocalDate.now();
        return d.getYear() + "q" + ((d.getMonthValue() - 1) / 3 + 1);
    }

    private static String require(Map<String, String> o, String name) {
        String v = o.get(name);
        if (v == null || v.isBlank()) {
            throw new IllegalArgumentException("--" + name + " is required");
        }
        return v;
    }

    private static final List<String> FLAGS = List.of("ec", "force", "self-signed");

    private static Map<String, String> parse(String[] args) {
        Map<String, String> m = new LinkedHashMap<>();
        for (int i = 1; i < args.length; i++) {
            String a = args[i];
            if (!a.startsWith("--")) {
                throw new IllegalArgumentException("Unexpected argument '" + a + "'");
            }
            String name = a.substring(2);
            boolean takesValue = i + 1 < args.length && !args[i + 1].startsWith("--");
            if (FLAGS.contains(name) || !takesValue) {
                m.put(name, "true");
            } else {
                m.put(name, args[++i]);
            }
        }
        return new HashMap<>(m);
    }

    private static final String USAGE = """
            mle-keytool: keys for message level encryption (JWS + JWE)

            CSR route (all environments). Private keys are created locally and never leave this machine.

            csr       1. Create a signing and an encryption key pair, write private keys and CSRs.
                --app NAME        application name; kids are NAME-sig-SUFFIX and NAME-enc-SUFFIX (required)
                --suffix S        kid suffix (default: current quarter, e.g. 2026q4)
                --ec              EC P-256 (ES256, ECDH-ES+A256KW) instead of RSA 3072 (PS256, RSA-OAEP-256)
                --subject DN      extra subject parts after CN=kid, e.g. "OU=Payments,O=Acme,C=US"
                --out DIR         output folder (default .)
                --force           overwrite existing key files
              Writes KID-key.pem (PRIVATE) and KID.csr for each key. CSRs request keyUsage
              digitalSignature (sig) and keyEncipherment (enc; keyAgreement for EC).

            complete  2. After the CA / Venafi signed the CSRs: put KID-cert.pem (and optional KID-chain.pem)
                      next to the keys and run this. Checks each cert matches its key and is valid.
                --app NAME --suffix S --dir DIR (default .)
                --p12             also write one PKCS12 per key (alias = kid); needs --password or MLE_P12_PASSWORD
              Writes NAME-own.jwks.json (PRIVATE, for Vault own-jwks) and NAME-public.jwks.json (for partners).

            import    Add one existing key or a partner's certificate to JWKS files (replaces the same kid).
                --use sig|enc     what the key is for (required)
                --cert FILE       PEM certificate (leaf first, chain may follow), optional --key FILE (PEM private key)
                --p12 FILE        or a PKCS12 file, with --password PW and --alias A if it has several entries
                --public-key FILE or a partner's bare PEM public key (BEGIN PUBLIC KEY; RSA >= 2048 or EC P-256),
                                  no certificate: needs --kid, goes to --public-jwks only, prints a thumbprint
                                  to confirm with the partner
                --kid KID         kid to use (default: certificate CN, or the PKCS12 alias; required with --public-key)
                --own-jwks FILE   private JWKS to add to (needed when a private key is given)
                --public-jwks F   public JWKS to add to (required); use this for partners' peer-jwks

            generate  Self-signed keys in one step. DEV/TEST ONLY, requires --self-signed.
                --self-signed --app NAME [--suffix S] [--ec] [--days N] [--out DIR] [--p12 --password PW]
            """;
}

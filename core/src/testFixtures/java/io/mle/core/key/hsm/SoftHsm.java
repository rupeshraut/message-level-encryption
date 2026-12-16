package io.mle.core.key.hsm;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Key;
import java.security.KeyStore;
import java.security.Provider;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;

/**
 * A throwaway SoftHSM2 token for tests. Needs the softhsm2 package (libsofthsm2 and softhsm2-util)
 * and the SOFTHSM2_CONF environment variable, which the Gradle test task sets. Keys are generated in
 * software with the JDK's keytool (so each gets a certificate with a key usage) and imported into the
 * token as sensitive, non-extractable objects, as an HSM would hold them after the CSR flow.
 */
public final class SoftHsm {

    public static final String PIN = "1234";

    private static final List<String> LIBRARY_CANDIDATES = List.of(
            "/usr/lib/softhsm/libsofthsm2.so",
            "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
            "/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so",
            "/usr/local/lib/softhsm/libsofthsm2.so",
            "/opt/homebrew/lib/softhsm/libsofthsm2.so",
            "/usr/lib64/pkcs11/libsofthsm2.so");

    private SoftHsm() {
    }

    /** The library path, or null when SoftHSM2 is not installed or SOFTHSM2_CONF is not set. */
    public static String library() {
        if (System.getenv("SOFTHSM2_CONF") == null) {
            return null;
        }
        String fromEnv = System.getenv("MLE_SOFTHSM_LIB");
        if (fromEnv != null && Files.exists(Path.of(fromEnv))) {
            return fromEnv;
        }
        return LIBRARY_CANDIDATES.stream().filter(p -> Files.exists(Path.of(p))).findFirst().orElse(null);
    }

    private static String initialized;

    /**
     * Creates a fresh token once per JVM and returns the SunPKCS11 configuration (inline) for it. Later calls
     * return the same configuration: re-creating the token under a loaded PKCS#11 library breaks it.
     */
    public static synchronized String initToken(String library) throws Exception {
        if (initialized == null) {
            initialized = createToken(library);
        }
        return initialized;
    }

    private static String createToken(String library) throws Exception {
        Path conf = Path.of(System.getenv("SOFTHSM2_CONF"));
        Path tokens = conf.getParent().resolve("tokens");
        if (Files.exists(tokens)) {
            try (Stream<Path> s = Files.walk(tokens)) {
                s.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }
        Files.createDirectories(tokens);
        Files.writeString(conf, "directories.tokendir = " + tokens + "\nobjectstore.backend = file\nlog.level = ERROR\n");
        run("softhsm2-util", "--init-token", "--free", "--label", "mle-test", "--pin", PIN, "--so-pin", "5678");
        return "--name=MleSoftHsm\n"
                + "library=" + library + "\n"
                + "slotListIndex=0\n"
                + "attributes(*, CKO_PRIVATE_KEY, *) = {\n  CKA_SENSITIVE = true\n  CKA_EXTRACTABLE = false\n}\n"
                + "attributes(*, CKO_PRIVATE_KEY, CKK_EC) = {\n  CKA_DERIVE = true\n}\n"
                // ECDH-ES: the shared secret derived in the HSM feeds the JOSE Concat KDF in software
                + "attributes(*, CKO_SECRET_KEY, *) = {\n  CKA_SENSITIVE = false\n  CKA_EXTRACTABLE = true\n}\n";
    }

    /**
     * Generates a key pair with a self-signed certificate and imports both into the token under the
     * alias.
     *
     * @param keyAlg   RSA or EC
     * @param keyUsage keytool KeyUsage extension value, e.g. digitalSignature
     */
    public static void importKey(Provider p11, String alias, String keyAlg, String keyUsage) throws Exception {
        Path dir = Files.createTempDirectory("mle-hsm");
        Path p12 = dir.resolve("k.p12");
        List<String> cmd = new ArrayList<>(List.of(keytoolPath(), "-genkeypair", "-alias", alias, "-keyalg", keyAlg,
                "-dname", "CN=" + alias, "-validity", "30", "-keystore", p12.toString(), "-storetype", "PKCS12",
                "-storepass", "changeit", "-ext", "KeyUsage:critical=" + keyUsage));
        cmd.addAll(keyAlg.equals("EC") ? List.of("-groupname", "secp256r1") : List.of("-keysize", "2048"));
        run(cmd.toArray(String[]::new));
        KeyStore sw = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(p12)) {
            sw.load(in, "changeit".toCharArray());
        }
        Key key = sw.getKey(alias, "changeit".toCharArray());
        KeyStore hsm = KeyStore.getInstance("PKCS11", p11);
        hsm.load(null, PIN.toCharArray());
        hsm.setKeyEntry(alias, key, null, sw.getCertificateChain(alias));
        Files.delete(p12);
        Files.delete(dir);
    }

    public static List<String> aliases(Provider p11) throws Exception {
        KeyStore hsm = KeyStore.getInstance("PKCS11", p11);
        hsm.load(null, PIN.toCharArray());
        return Collections.list(hsm.aliases());
    }

    private static String keytoolPath() {
        return Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
    }

    private static void run(String... cmd) throws IOException, InterruptedException {
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes());
        if (p.waitFor() != 0) {
            throw new IllegalStateException(String.join(" ", cmd) + " failed: " + out);
        }
    }
}

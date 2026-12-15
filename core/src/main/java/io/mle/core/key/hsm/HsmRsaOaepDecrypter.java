package io.mle.core.key.hsm;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEDecrypter;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.crypto.impl.ContentCryptoProvider;
import com.nimbusds.jose.crypto.impl.CriticalHeaderParamsDeferral;
import com.nimbusds.jose.crypto.impl.RSACryptoProvider;
import com.nimbusds.jose.crypto.opts.OptionUtils;
import com.nimbusds.jose.util.Base64URL;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

/**
 * RSA-OAEP JWE decrypter for private keys that stay in an HSM.
 *
 * <p>Java's SunPKCS11 provider has no OAEP cipher (as of JDK 21), even when the HSM supports
 * CKM_RSA_PKCS_OAEP, so Nimbus' {@code RSADecrypter} cannot use a PKCS#11 key for RSA-OAEP-256.
 * This class works in one of two modes, picked once per key:
 * <ul>
 *   <li>{@link Mode#NATIVE}: the provider's own OAEP cipher (vendor JCA providers usually have one).</li>
 *   <li>{@link Mode#RAW_RSA}: the HSM does the raw RSA private-key operation (CKM_RSA_X_509,
 *       {@code RSA/ECB/NoPadding}) and the OAEP padding (RFC 8017, 7.1.2) is removed here. The
 *       private key still never leaves the HSM.</li>
 * </ul>
 *
 * <p>Like Nimbus, an invalid encrypted key does not raise a distinct error: a random CEK is used
 * instead, so the content decryption fails the same way as for a tampered ciphertext. This keeps
 * the receiver from acting as a padding oracle.
 */
final class HsmRsaOaepDecrypter extends RSACryptoProvider implements JWEDecrypter {

    enum Mode { NATIVE, RAW_RSA }

    private final PrivateKey privateKey;
    private final int modulusBytes;
    private final Provider provider;
    private final JWEAlgorithm alg;
    private final String digest;
    private final Mode mode;
    private final CriticalHeaderParamsDeferral critPolicy = new CriticalHeaderParamsDeferral();

    HsmRsaOaepDecrypter(PrivateKey privateKey, int modulusBytes, Provider provider, JWEAlgorithm alg, Mode mode) {
        super(null);
        this.privateKey = privateKey;
        this.modulusBytes = modulusBytes;
        this.provider = provider;
        this.alg = alg;
        this.digest = digestFor(alg);
        this.mode = mode;
    }

    Mode mode() {
        return mode;
    }

    /** Whether the provider can do OAEP with this digest and key itself. */
    static boolean providerSupportsOaep(PrivateKey key, Provider provider, JWEAlgorithm alg) {
        try {
            nativeCipher(key, provider, digestFor(alg));
            return true;
        } catch (GeneralSecurityException | RuntimeException e) {
            return false;
        }
    }

    /** Whether the provider can do the raw RSA private-key operation with this key. */
    static boolean providerSupportsRawRsa(PrivateKey key, Provider provider) {
        try {
            rawCipher(key, provider);
            return true;
        } catch (GeneralSecurityException | RuntimeException e) {
            return false;
        }
    }

    static boolean isOaep(JWEAlgorithm alg) {
        return alg != null && java.util.Set.of("RSA-OAEP", "RSA-OAEP-256", "RSA-OAEP-384", "RSA-OAEP-512").contains(alg.getName());
    }

    private static String digestFor(JWEAlgorithm alg) {
        return switch (alg.getName()) {
            case "RSA-OAEP" -> "SHA-1";
            case "RSA-OAEP-256" -> "SHA-256";
            case "RSA-OAEP-384" -> "SHA-384";
            case "RSA-OAEP-512" -> "SHA-512";
            default -> throw new IllegalArgumentException("Not an RSA-OAEP algorithm: " + alg);
        };
    }

    private static Cipher nativeCipher(PrivateKey key, Provider provider, String digest) throws GeneralSecurityException {
        OAEPParameterSpec spec = new OAEPParameterSpec(digest, "MGF1", new MGF1ParameterSpec(digest), PSource.PSpecified.DEFAULT);
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPPadding", provider);
        c.init(Cipher.DECRYPT_MODE, key, spec);
        return c;
    }

    private static Cipher rawCipher(PrivateKey key, Provider provider) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("RSA/ECB/NoPadding", provider);
        c.init(Cipher.DECRYPT_MODE, key);
        return c;
    }

    @Override
    public byte[] decrypt(JWEHeader header, Base64URL encryptedKey, Base64URL iv, Base64URL cipherText,
                          Base64URL authTag, byte[] aad) throws JOSEException {
        if (encryptedKey == null) {
            throw new JOSEException("Missing JWE encrypted key");
        }
        if (iv == null) {
            throw new JOSEException("Missing JWE initialization vector (IV)");
        }
        if (authTag == null) {
            throw new JOSEException("Missing JWE authentication tag");
        }
        critPolicy.ensureHeaderPasses(header);
        if (!alg.equals(header.getAlgorithm())) {
            throw new JOSEException("Expected JWE algorithm " + alg + ", got " + header.getAlgorithm());
        }
        int cekBytes = header.getEncryptionMethod().cekBitLength() / 8;
        byte[] cek = unwrap(encryptedKey.decode());
        if (cek == null || cek.length != cekBytes) {
            // Same outcome as a bad tag: no oracle on the key unwrapping step.
            cek = new byte[cekBytes];
            getJCAContext().getSecureRandom().nextBytes(cek);
        }
        SecretKey key = new SecretKeySpec(cek, "AES");
        return ContentCryptoProvider.decrypt(header, aad, encryptedKey, iv, cipherText, authTag, key, getJCAContext(),
                OptionUtils.resolveMaxDecompressedPlainTextLength(java.util.Collections.emptySet()));
    }

    private byte[] unwrap(byte[] encrypted) throws JOSEException {
        if (encrypted.length != modulusBytes) {
            return null;
        }
        try {
            if (mode == Mode.NATIVE) {
                return nativeCipher(privateKey, provider, digest).doFinal(encrypted);
            }
            byte[] em = rawCipher(privateKey, provider).doFinal(encrypted);
            return oaepDecode(leftPad(em, modulusBytes), MessageDigest.getInstance(digest));
        } catch (NoSuchAlgorithmException e) {
            throw new JOSEException("Digest " + digest + " is not available: " + e.getMessage(), e);
        } catch (GeneralSecurityException e) {
            return null;
        }
    }

    private static byte[] leftPad(byte[] em, int k) {
        if (em.length == k) {
            return em;
        }
        if (em.length > k) {
            return new byte[k]; // decodes as invalid
        }
        byte[] out = new byte[k];
        System.arraycopy(em, 0, out, k - em.length, em.length);
        return out;
    }

    /**
     * EME-OAEP decoding (RFC 8017, section 7.1.2, steps 3a to 3g) with an empty label, MGF1 over the
     * same digest. Branch-free over the padding bytes; returns {@code null} when the encoding is invalid.
     */
    static byte[] oaepDecode(byte[] em, MessageDigest md) {
        int k = em.length;
        int hLen = md.getDigestLength();
        if (k < 2 * hLen + 2) {
            return null;
        }
        md.reset();
        byte[] lHash = md.digest();
        byte[] maskedSeed = Arrays.copyOfRange(em, 1, 1 + hLen);
        byte[] maskedDb = Arrays.copyOfRange(em, 1 + hLen, k);
        byte[] seed = xor(maskedSeed, mgf1(md, maskedDb, hLen));
        byte[] db = xor(maskedDb, mgf1(md, seed, k - hLen - 1));

        int bad = em[0] & 0xff;
        for (int i = 0; i < hLen; i++) {
            bad |= (db[i] ^ lHash[i]) & 0xff;
        }
        int lookingForOne = 1;
        int index = 0;
        int invalidPs = 0;
        for (int i = hLen; i < db.length; i++) {
            int b = db[i] & 0xff;
            int isZero = (b - 1) >>> 31;
            int isOne = ((b ^ 1) - 1) >>> 31;
            index |= i & -(lookingForOne & isOne);
            invalidPs |= lookingForOne & (1 - isZero) & (1 - isOne);
            lookingForOne &= 1 - isOne;
        }
        bad |= lookingForOne | invalidPs;
        if (bad != 0) {
            return null;
        }
        return Arrays.copyOfRange(db, index + 1, db.length);
    }

    static byte[] mgf1(MessageDigest md, byte[] seed, int length) {
        byte[] out = new byte[length];
        int offset = 0;
        for (int counter = 0; offset < length; counter++) {
            md.reset();
            md.update(seed);
            md.update(new byte[] {(byte) (counter >>> 24), (byte) (counter >>> 16), (byte) (counter >>> 8), (byte) counter});
            byte[] h = md.digest();
            int n = Math.min(h.length, length - offset);
            System.arraycopy(h, 0, out, offset, n);
            offset += n;
        }
        return out;
    }

    private static byte[] xor(byte[] a, byte[] b) {
        byte[] out = new byte[a.length];
        for (int i = 0; i < a.length; i++) {
            out[i] = (byte) (a[i] ^ b[i]);
        }
        return out;
    }
}

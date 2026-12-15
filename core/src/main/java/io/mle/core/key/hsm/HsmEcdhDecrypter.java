package io.mle.core.key.hsm;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWEDecrypter;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.crypto.impl.CriticalHeaderParamsDeferral;
import com.nimbusds.jose.crypto.impl.ECDH;
import com.nimbusds.jose.crypto.impl.ECDHCryptoProvider;
import com.nimbusds.jose.crypto.opts.OptionUtils;
import com.nimbusds.jose.crypto.utils.ECChecks;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.util.Base64URL;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.interfaces.ECPublicKey;
import java.util.Collections;
import java.util.Set;
import javax.crypto.SecretKey;

/**
 * ECDH-ES JWE decrypter for an HSM key. Only the key agreement runs in the HSM provider; the Concat
 * KDF and AES key unwrap run in software (SunPKCS11 has no AESWrap), so the HSM policy must let the
 * derived shared secret be read (CKA_SENSITIVE false, CKA_EXTRACTABLE true on derived secret keys).
 */
final class HsmEcdhDecrypter extends ECDHCryptoProvider implements JWEDecrypter {

    private final PrivateKey privateKey;
    private final ECPublicKey publicKey;
    private final Provider provider;
    private final CriticalHeaderParamsDeferral critPolicy = new CriticalHeaderParamsDeferral();

    HsmEcdhDecrypter(PrivateKey privateKey, ECKey jwk, Provider provider) throws JOSEException {
        super(jwk.getCurve(), null);
        this.privateKey = privateKey;
        this.publicKey = jwk.toECPublicKey();
        this.provider = provider;
    }

    @Override
    public Set<Curve> supportedEllipticCurves() {
        return com.nimbusds.jose.crypto.ECDHDecrypter.SUPPORTED_ELLIPTIC_CURVES; // called by the super constructor
    }

    @Override
    public byte[] decrypt(JWEHeader header, Base64URL encryptedKey, Base64URL iv, Base64URL cipherText,
                          Base64URL authTag, byte[] aad) throws JOSEException {
        critPolicy.ensureHeaderPasses(header);
        if (!(header.getEphemeralPublicKey() instanceof ECKey epk)) {
            throw new JOSEException("Missing or non-EC ephemeral public key (epk) in the JWE header");
        }
        if (!getCurve().equals(epk.getCurve())) {
            throw new JOSEException("The ephemeral key is on curve " + epk.getCurve() + ", expected " + getCurve());
        }
        ECPublicKey ephemeral = epk.toECPublicKey();
        if (!ECChecks.isPointOnCurve(ephemeral, publicKey.getParams())) {
            throw new JOSEException("Invalid ephemeral public key: point not on the expected curve");
        }
        SecretKey z = ECDH.deriveSharedSecret(ephemeral, privateKey, provider);
        return decryptWithZ(header, aad, z, encryptedKey, iv, cipherText, authTag,
                OptionUtils.resolveMaxDecompressedPlainTextLength(Collections.emptySet()));
    }
}

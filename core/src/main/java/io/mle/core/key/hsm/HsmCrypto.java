package io.mle.core.key.hsm;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEDecrypter;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSADecrypter;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.RSAKey;
import io.mle.core.MleException;
import io.mle.core.MleException.Reason;
import io.mle.core.key.PrivateKeyCrypto;
import java.security.PrivateKey;
import java.security.Provider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Nimbus signers and decrypters that run the private-key step in the HSM's JCA provider. */
final class HsmCrypto implements PrivateKeyCrypto {

    private static final Logger log = LoggerFactory.getLogger(HsmCrypto.class);

    private final Provider provider;
    private final HsmKeyProvider.OaepMode oaepMode;

    HsmCrypto(Provider provider, HsmKeyProvider.OaepMode oaepMode) {
        this.provider = provider;
        this.oaepMode = oaepMode;
    }

    @Override
    public JWSSigner signer(JWK key) throws JOSEException {
        if (key instanceof RSAKey rsa && rsa.isPrivate()) {
            RSASSASigner signer = new RSASSASigner(rsa.toPrivateKey());
            signer.getJCAContext().setProvider(provider);
            return signer;
        }
        if (key instanceof ECKey ec && ec.isPrivate()) {
            ECDSASigner signer = new ECDSASigner(ec.toPrivateKey(), ec.getCurve());
            signer.getJCAContext().setProvider(provider);
            return signer;
        }
        return null;
    }

    @Override
    public JWEDecrypter decrypter(JWK key, JWEAlgorithm alg) throws JOSEException {
        if (key instanceof RSAKey rsa && rsa.isPrivate()) {
            PrivateKey pk = rsa.toPrivateKey();
            if (HsmRsaOaepDecrypter.isOaep(alg)) {
                return oaepDecrypter(rsa, pk, alg);
            }
            RSADecrypter decrypter = new RSADecrypter(pk);
            decrypter.getJCAContext().setKeyEncryptionProvider(provider);
            return decrypter;
        }
        if (key instanceof ECKey ec && ec.isPrivate()) {
            return new HsmEcdhDecrypter(ec.toPrivateKey(), ec, provider);
        }
        return null;
    }

    private JWEDecrypter oaepDecrypter(RSAKey rsa, PrivateKey pk, JWEAlgorithm alg) {
        int modulusBytes = (rsa.getModulus().decodeToBigInteger().bitLength() + 7) / 8;
        HsmRsaOaepDecrypter.Mode mode = switch (oaepMode) {
            case NATIVE -> {
                if (!HsmRsaOaepDecrypter.providerSupportsOaep(pk, provider, alg)) {
                    throw new MleException(Reason.KEY_NOT_FOUND, "Provider " + provider.getName()
                            + " cannot do " + alg + " with key '" + rsa.getKeyID() + "' (oaep-mode is native)");
                }
                yield HsmRsaOaepDecrypter.Mode.NATIVE;
            }
            case RAW_RSA -> HsmRsaOaepDecrypter.Mode.RAW_RSA;
            case AUTO -> HsmRsaOaepDecrypter.providerSupportsOaep(pk, provider, alg)
                    ? HsmRsaOaepDecrypter.Mode.NATIVE : HsmRsaOaepDecrypter.Mode.RAW_RSA;
        };
        if (mode == HsmRsaOaepDecrypter.Mode.RAW_RSA && !HsmRsaOaepDecrypter.providerSupportsRawRsa(pk, provider)) {
            throw new MleException(Reason.KEY_NOT_FOUND, "Provider " + provider.getName() + " has no OAEP cipher for "
                    + alg + " and refuses raw RSA (CKM_RSA_X_509) with key '" + rsa.getKeyID()
                    + "'. Use the HSM vendor's JCA provider, allow CKM_RSA_X_509 for decryption keys, or switch the inbound algorithm");
        }
        log.debug("HSM key '{}' decrypts {} with {} via {}", rsa.getKeyID(), alg, mode, provider.getName());
        return new HsmRsaOaepDecrypter(pk, modulusBytes, provider, alg, mode);
    }
}

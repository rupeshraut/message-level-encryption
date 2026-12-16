package io.mle.core;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import com.nimbusds.jose.jwk.RSAKey;
import io.mle.core.MleException.Reason;
import java.util.Set;

/** Algorithm defaults and allow lists. */
final class Algorithms {

    static final Set<JWSAlgorithm> DEFAULT_ALLOWED_JWS = Set.of(
            JWSAlgorithm.PS256, JWSAlgorithm.PS384, JWSAlgorithm.PS512,
            JWSAlgorithm.RS256, JWSAlgorithm.RS384, JWSAlgorithm.RS512,
            JWSAlgorithm.ES256, JWSAlgorithm.ES384, JWSAlgorithm.ES512);

    static final Set<JWEAlgorithm> DEFAULT_ALLOWED_JWE = Set.of(
            JWEAlgorithm.RSA_OAEP_256, JWEAlgorithm.RSA_OAEP_384, JWEAlgorithm.RSA_OAEP_512,
            JWEAlgorithm.ECDH_ES, JWEAlgorithm.ECDH_ES_A128KW, JWEAlgorithm.ECDH_ES_A192KW, JWEAlgorithm.ECDH_ES_A256KW);

    /** Shared-key algorithms, accepted only when configured explicitly. Used for outbound defaults of oct keys. */
    static final Set<JWEAlgorithm> SYMMETRIC_JWE = Set.of(
            JWEAlgorithm.A128KW, JWEAlgorithm.A192KW, JWEAlgorithm.A256KW,
            JWEAlgorithm.A128GCMKW, JWEAlgorithm.A192GCMKW, JWEAlgorithm.A256GCMKW,
            JWEAlgorithm.DIR);

    static final Set<EncryptionMethod> DEFAULT_ALLOWED_ENC = Set.of(
            EncryptionMethod.A128GCM, EncryptionMethod.A192GCM, EncryptionMethod.A256GCM);

    private Algorithms() {
    }

    static JWSAlgorithm defaultJwsAlgorithm(JWK key) {
        if (key.getAlgorithm() != null && JWSAlgorithm.Family.SIGNATURE.contains(JWSAlgorithm.parse(key.getAlgorithm().getName()))) {
            return JWSAlgorithm.parse(key.getAlgorithm().getName());
        }
        if (key instanceof RSAKey) {
            return JWSAlgorithm.PS256;
        }
        if (key instanceof ECKey ec) {
            Curve crv = ec.getCurve();
            if (Curve.P_384.equals(crv)) {
                return JWSAlgorithm.ES384;
            }
            if (Curve.P_521.equals(crv)) {
                return JWSAlgorithm.ES512;
            }
            return JWSAlgorithm.ES256;
        }
        if (key instanceof OctetSequenceKey) {
            return JWSAlgorithm.HS256;
        }
        throw new MleException(Reason.PROTECTION_FAILED, "Unsupported signing key type " + key.getKeyType());
    }

    static JWEAlgorithm defaultJweAlgorithm(JWK key) {
        if (key.getAlgorithm() != null) {
            JWEAlgorithm fromKey = JWEAlgorithm.parse(key.getAlgorithm().getName());
            if (DEFAULT_ALLOWED_JWE.contains(fromKey) || SYMMETRIC_JWE.contains(fromKey)) {
                return fromKey;
            }
        }
        if (key instanceof RSAKey) {
            return JWEAlgorithm.RSA_OAEP_256;
        }
        if (key instanceof ECKey) {
            return JWEAlgorithm.ECDH_ES_A256KW;
        }
        if (key instanceof OctetSequenceKey) {
            return JWEAlgorithm.A256KW;
        }
        throw new MleException(Reason.PROTECTION_FAILED, "Unsupported encryption key type " + key.getKeyType());
    }
}

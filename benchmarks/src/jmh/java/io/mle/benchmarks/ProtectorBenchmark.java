package io.mle.benchmarks;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import io.mle.core.PayloadProtector;
import io.mle.core.ProtectionMode;
import io.mle.core.key.JwkSetKeyProvider;
import io.mle.core.key.KeyProvider;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Level;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Param;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;

/**
 * Cost of {@link PayloadProtector#protect(byte[])} (sender) and {@link PayloadProtector#unprotect(String)}
 * (receiver) per key type, protection mode and payload size.
 *
 * <p>Key setups:
 * <ul>
 *   <li>{@code RSA_3072}: PS256 + RSA-OAEP-256 / A256GCM (library defaults for RSA keys)</li>
 *   <li>{@code RSA_2048}: same algorithms, smaller modulus</li>
 *   <li>{@code EC_P256}: ES256 + ECDH-ES / A256GCM</li>
 * </ul>
 * Separate signing and encryption keys are used, as in production. The protector sends to itself, so one
 * process both signs/encrypts and verifies/decrypts.
 */
@State(Scope.Benchmark)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
public class ProtectorBenchmark {

    public enum Keys { RSA_3072, RSA_2048, EC_P256 }

    @Param({"RSA_3072", "RSA_2048", "EC_P256"})
    public Keys keys;

    @Param({"SIGN_THEN_ENCRYPT", "ENCRYPT_ONLY"})
    public ProtectionMode mode;

    /** Payload size in bytes. */
    @Param({"1024", "10240", "102400"})
    public int size;

    private PayloadProtector protector;
    private byte[] payload;
    private String protectedPayload;

    @Setup(Level.Trial)
    public void setup() throws JOSEException {
        JWK sig;
        JWK enc;
        PayloadProtector.Builder builder = PayloadProtector.builder().mode(mode);
        switch (keys) {
            case RSA_3072 -> {
                sig = new RSAKeyGenerator(3072).keyID("bench-sig").keyUse(KeyUse.SIGNATURE).generate();
                enc = new RSAKeyGenerator(3072).keyID("bench-enc").keyUse(KeyUse.ENCRYPTION).generate();
            }
            case RSA_2048 -> {
                sig = new RSAKeyGenerator(2048).keyID("bench-sig").keyUse(KeyUse.SIGNATURE).generate();
                enc = new RSAKeyGenerator(2048).keyID("bench-enc").keyUse(KeyUse.ENCRYPTION).generate();
            }
            case EC_P256 -> {
                sig = new ECKeyGenerator(Curve.P_256).keyID("bench-sig").keyUse(KeyUse.SIGNATURE).generate();
                enc = new ECKeyGenerator(Curve.P_256).keyID("bench-enc").keyUse(KeyUse.ENCRYPTION).generate();
                builder.jweAlgorithm(JWEAlgorithm.ECDH_ES);
            }
            default -> throw new IllegalStateException(keys.name());
        }
        JWKSet own = new JWKSet(List.of(sig, enc));
        KeyProvider provider = JwkSetKeyProvider.builder().ownKeys(own).peerKeys(own).build();
        protector = builder.keyProvider(provider).build();

        payload = jsonPayload(size);
        protectedPayload = protector.protect(payload);
        if (!java.util.Arrays.equals(payload, protector.unprotect(protectedPayload))) {
            throw new IllegalStateException("Round trip failed for " + keys + " " + mode);
        }
    }

    /** Sender cost: sign (private key) + encrypt (public key), or encrypt only. */
    @Benchmark
    public String protect() {
        return protector.protect(payload);
    }

    /** Receiver cost: decrypt (private key) + verify (public key), or decrypt only. */
    @Benchmark
    public byte[] unprotect() {
        return protector.unprotect(protectedPayload);
    }

    private static byte[] jsonPayload(int size) {
        StringBuilder sb = new StringBuilder(size + 64).append("{\"items\":[");
        int i = 0;
        while (sb.length() < size - 40) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append("{\"id\":").append(i).append(",\"amount\":").append(i * 7 % 1000).append(".25}");
            i++;
        }
        sb.append("],\"pad\":\"");
        while (sb.length() < size - 2) {
            sb.append('x');
        }
        sb.append("\"}");
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }
}

package io.mle.kafka;

import io.mle.core.InboundPolicy;
import io.mle.core.MleSwitch;
import io.mle.core.PayloadProtector;
import io.mle.core.ProtectionMode;
import io.mle.core.UnprotectedPayload;
import io.mle.core.key.KeyProvider;
import io.mle.core.key.KeyProviders;
import java.util.Map;

/** Test helper around the real core protector, with a runtime switch and a mutable inbound policy. */
final class TestProtector implements PayloadProtector {
    private static final KeyProvider KEYS = KeyProviders.generateForTesting();

    final MleSwitch enabled = new MleSwitch(true);
    private final PayloadProtector required =
            PayloadProtector.builder().keyProvider(KEYS).enabledWhen(enabled).inboundPolicy(InboundPolicy.REQUIRED).build();
    private final PayloadProtector optional =
            PayloadProtector.builder().keyProvider(KEYS).enabledWhen(enabled).inboundPolicy(InboundPolicy.OPTIONAL).build();
    volatile InboundPolicy policy = InboundPolicy.REQUIRED;

    private PayloadProtector current() { return policy == InboundPolicy.REQUIRED ? required : optional; }
    @Override public boolean isEnabled() { return current().isEnabled(); }
    @Override public InboundPolicy inboundPolicy() { return policy; }
    @Override public ProtectionMode mode() { return current().mode(); }
    @Override public String protect(byte[] p, Map<String, Object> h) { return current().protect(p, h); }
    @Override public UnprotectedPayload unprotectWithHeaders(String jose) { return current().unprotectWithHeaders(jose); }
}

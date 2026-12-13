package io.mle.rest;

import io.mle.core.InboundPolicy;
import io.mle.core.PayloadProtector;
import io.mle.core.key.KeyProviders;

import java.util.concurrent.atomic.AtomicBoolean;

/** A client and a server protector with crossed keys, sharing one on/off switch. */
public final class TestProtectors {
    public final AtomicBoolean enabled = new AtomicBoolean(true);
    public final PayloadProtector client;
    public final PayloadProtector server;

    public TestProtectors(InboundPolicy serverPolicy) {
        KeyProviders.TestParties parties = KeyProviders.generateTestParties();
        client = PayloadProtector.builder().keyProvider(parties.alice())
                .enabledWhen(enabled::get).build();
        server = PayloadProtector.builder().keyProvider(parties.bob())
                .enabledWhen(enabled::get).inboundPolicy(serverPolicy).build();
    }
}

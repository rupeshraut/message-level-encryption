package io.mle.core;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;

/**
 * Thread-safe runtime on/off switch. Pass it to {@link PayloadProtector.Builder#enabledWhen}
 * to turn protection on or off without rebuilding the protector. Spring users can instead
 * pass a supplier bound to a refreshable property.
 */
public final class MleSwitch implements BooleanSupplier {

    private final AtomicBoolean enabled;

    public MleSwitch(boolean initiallyEnabled) {
        this.enabled = new AtomicBoolean(initiallyEnabled);
    }

    public void enable() {
        set(true);
    }

    public void disable() {
        set(false);
    }

    public void set(boolean value) {
        if (enabled.getAndSet(value) != value) {
            if (value) {
                LOG.info("Message level encryption switched ON");
            } else {
                LOG.warn("Message level encryption switched OFF: outbound payloads now go out in clear");
            }
        }
    }

    private static final org.slf4j.Logger LOG = org.slf4j.LoggerFactory.getLogger(MleSwitch.class);

    @Override
    public boolean getAsBoolean() {
        return enabled.get();
    }
}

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
        enabled.set(true);
    }

    public void disable() {
        enabled.set(false);
    }

    public void set(boolean value) {
        enabled.set(value);
    }

    @Override
    public boolean getAsBoolean() {
        return enabled.get();
    }
}

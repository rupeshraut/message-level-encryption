package io.mle.core;

/** How interceptors treat inbound payloads that are not JOSE objects. */
public enum InboundPolicy {
    /** Every inbound payload must be protected; anything else is rejected. The default. */
    REQUIRED,
    /**
     * Payloads that do not look like JOSE compact serialization are passed through untouched.
     * Intended for rollouts where some senders have not enabled protection yet.
     */
    OPTIONAL
}

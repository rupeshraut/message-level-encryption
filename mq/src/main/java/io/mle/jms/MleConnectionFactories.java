package io.mle.jms;

import io.mle.core.PayloadProtector;
import jakarta.jms.ConnectionFactory;

/**
 * Entry point for JMS: wrap the provider's {@link ConnectionFactory} once and use the wrapper
 * everywhere (plain JMS, JMSContext, Spring JmsTemplate, listener containers).
 *
 * <pre>{@code
 * ConnectionFactory cf = MleConnectionFactories.wrap(ibmMqOrSolaceFactory, protector);
 * }</pre>
 * Messages are protected on send and unprotected on receive; switching the protector off sends in
 * clear while still decrypting protected messages that arrive.
 *
 * <p>The returned object implements every public interface of the original factory (for example
 * QueueConnectionFactory, TopicConnectionFactory, XAConnectionFactory), but it is not an instance of
 * the vendor class, so finish vendor-specific setup before wrapping.
 */
public final class MleConnectionFactories {

    private MleConnectionFactories() {}

    /**
     * Wraps the factory. The result can be cast to any JMS interface the original implements
     * (QueueConnectionFactory, TopicConnectionFactory, XAConnectionFactory, ...).
     */
    public static ConnectionFactory wrap(ConnectionFactory factory, PayloadProtector protector) {
        return (ConnectionFactory) MleJmsProxy.wrap(factory, new MleJmsCodec(protector), null);
    }

    public static boolean isWrapped(Object factory) {
        return MleJmsProxy.isWrapped(factory);
    }

    /** Returns the original factory behind a wrapper (or the argument itself). */
    public static Object unwrap(Object factory) {
        return MleJmsProxy.unwrap(factory);
    }
}

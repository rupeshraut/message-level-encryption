package io.mle.jms;

import jakarta.jms.BytesMessage;
import jakarta.jms.Connection;
import jakarta.jms.ConnectionFactory;
import jakarta.jms.Destination;
import jakarta.jms.JMSConsumer;
import jakarta.jms.JMSContext;
import jakarta.jms.JMSException;
import jakarta.jms.JMSProducer;
import jakarta.jms.JMSRuntimeException;
import jakarta.jms.Message;
import jakarta.jms.MessageConsumer;
import jakarta.jms.MessageListener;
import jakarta.jms.MessageProducer;
import jakarta.jms.Session;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Proxy;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * One dynamic-proxy handler for the whole JMS object graph: factory, connection, session, context,
 * producer and consumer. JMS has no interceptor API, so this is the vendor-neutral way to hook
 * send/receive for IBM MQ, Solace, Artemis and any other Jakarta JMS 3.x provider.
 */
final class MleJmsProxy implements InvocationHandler {

    private static final Class<?>[] WRAPPED = {
        ConnectionFactory.class, Connection.class, Session.class, JMSContext.class,
        MessageProducer.class, MessageConsumer.class, JMSProducer.class, JMSConsumer.class
    };

    private final Object target;
    private final MleJmsCodec codec;
    /** For JMSProducer only: the real context that created it, used to build messages from bodies. */
    private final JMSContext context;

    private MleJmsProxy(Object target, MleJmsCodec codec, JMSContext context) {
        this.target = target;
        this.codec = codec;
        this.context = context;
    }

    static boolean isWrapped(Object o) {
        return o != null && Proxy.isProxyClass(o.getClass()) && Proxy.getInvocationHandler(o) instanceof MleJmsProxy;
    }

    static Object unwrap(Object o) {
        return isWrapped(o) ? ((MleJmsProxy) Proxy.getInvocationHandler(o)).target : o;
    }

    static Object wrap(Object target, MleJmsCodec codec, JMSContext context) {
        if (target == null || isWrapped(target)) {
            return target;
        }
        Set<Class<?>> interfaces = new LinkedHashSet<>();
        for (Class<?> c = target.getClass(); c != null; c = c.getSuperclass()) {
            collect(c, interfaces);
        }
        ClassLoader cl = target.getClass().getClassLoader();
        if (cl == null) cl = MleJmsProxy.class.getClassLoader();
        // Keep only public interfaces visible from the loader; vendor-internal ones would break Proxy.
        ClassLoader loader = cl;
        Class<?>[] visible = interfaces.stream()
                .filter(i -> Modifier.isPublic(i.getModifiers()) && visibleFrom(i, loader))
                .toArray(Class<?>[]::new);
        return Proxy.newProxyInstance(cl, visible, new MleJmsProxy(target, codec, context));
    }

    private static void collect(Class<?> c, Set<Class<?>> out) {
        for (Class<?> i : c.getInterfaces()) {
            if (out.add(i)) collect(i, out);
        }
    }

    private static boolean visibleFrom(Class<?> i, ClassLoader cl) {
        try {
            return Class.forName(i.getName(), false, cl) == i;
        } catch (ClassNotFoundException e) {
            return false;
        }
    }

    @Override
    public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
        String name = method.getName();
        if (method.getDeclaringClass() == Object.class) {
            switch (name) {
                case "equals": return proxy == args[0];
                case "hashCode": return System.identityHashCode(proxy);
                case "toString": return "Mle[" + target + "]";
                default: break;
            }
        }

        // ---- outbound ----
        if (target instanceof MessageProducer producer && name.equals("send") && args != null) {
            Destination destination = args[0] instanceof Destination d ? d : producer.getDestination();
            for (Object a : args) {
                if (a instanceof Message m) codec.protect(m, destination);
            }
        } else if (target instanceof JMSProducer && name.equals("send") && args != null && args.length == 2) {
            Object body = args[1];
            Message msg = toProtectedMessage((Destination) args[0], body);
            if (msg != null) {
                ((JMSProducer) target).send((Destination) args[0], msg);
                return proxy;
            }
        } else if (name.equals("setMessageListener") && args != null && args[0] instanceof MessageListener l
                && (target instanceof MessageConsumer || target instanceof JMSConsumer)) {
            args = new Object[] {unprotectingListener(l)};
        } else if (target instanceof JMSConsumer c && name.startsWith("receiveBody")) {
            Message m = switch (name) {
                case "receiveBodyNoWait" -> c.receiveNoWait();
                default -> args.length == 2 ? c.receive((Long) args[1]) : c.receive();
            };
            if (m == null) return null;
            unprotectRuntime(m);
            try {
                return m.getBody((Class<?>) args[0]);
            } catch (JMSException e) {
                throw runtime(e);
            }
        }

        Object result;
        try {
            result = method.invoke(target, args);
        } catch (InvocationTargetException e) {
            throw e.getCause();
        }

        // ---- inbound ----
        if (result instanceof Message m && name.startsWith("receive")) {
            if (target instanceof MessageConsumer) {
                return codec.unprotect(m);
            }
            if (target instanceof JMSConsumer) {
                return unprotectRuntime(m);
            }
        }

        // ---- keep the graph wrapped ----
        if (result == target) {
            return proxy; // fluent JMSProducer setters
        }
        if (result != null && method.getReturnType() != void.class && isWrappable(result)) {
            JMSContext ctx = result instanceof JMSProducer
                    ? (target instanceof JMSContext jc ? jc : context) : null;
            return wrap(result, codec, ctx);
        }
        return result;
    }

    private static boolean isWrappable(Object o) {
        for (Class<?> c : WRAPPED) {
            if (c.isInstance(o)) return true;
        }
        return false;
    }

    /** Converts a JMSProducer body into a protected message, or returns null to send as-is. */
    private Message toProtectedMessage(Destination destination, Object body) throws JMSException {
        if (!codec.enabled(destination)) {
            return null;
        }
        Message msg;
        if (body instanceof Message m) {
            msg = m;
        } else if (body instanceof String s) {
            msg = context.createTextMessage(s);
        } else if (body instanceof byte[] b) {
            BytesMessage bm = context.createBytesMessage();
            bm.writeBytes(b);
            msg = bm;
        } else if (body == null) {
            return null;
        } else {
            throw new JMSRuntimeException("Message level encryption supports only String and byte[] bodies, got "
                    + body.getClass().getName());
        }
        codec.protect(msg, destination);
        return msg;
    }

    private MessageListener unprotectingListener(MessageListener l) {
        if (l instanceof UnprotectingListener) return l;
        return new UnprotectingListener(l, codec);
    }

    private Message unprotectRuntime(Message m) {
        try {
            return codec.unprotect(m);
        } catch (JMSException e) {
            throw runtime(e);
        }
    }

    private static JMSRuntimeException runtime(JMSException e) {
        return new JMSRuntimeException(e.getMessage(), e.getErrorCode(), e);
    }

    private record UnprotectingListener(MessageListener delegate, MleJmsCodec codec) implements MessageListener {
        @Override
        public void onMessage(Message message) {
            try {
                codec.unprotect(message);
            } catch (JMSException e) {
                // Thrown so the provider redelivers / dead-letters instead of handing over ciphertext.
                throw runtime(e);
            }
            delegate.onMessage(message);
        }
    }
}

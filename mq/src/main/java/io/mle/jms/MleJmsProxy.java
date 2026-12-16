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
    /** For Session, JMSContext and their consumers: message ids waiting for commit (AFTER_PROCESSING routes). */
    private final ReplayState replay;
    /**
     * For consumers: the queue or topic the application subscribed to. Inbound routes are picked from it,
     * never from the message's JMSDestination header, which the sender writes (IBM MQ RFH2) and could
     * set to another queue's name to get that queue's route.
     */
    private final Destination consumerDestination;

    private MleJmsProxy(Object target, MleJmsCodec codec, JMSContext context, ReplayState replay,
                        Destination consumerDestination) {
        this.target = target;
        this.codec = codec;
        this.context = context;
        this.replay = replay;
        this.consumerDestination = consumerDestination;
    }

    /**
     * Message ids of one session that pass the duplicate check but are recorded only once processing
     * succeeded. In a transacted session (or a JMSContext in CLIENT_ACKNOWLEDGE) that is the commit
     * (or acknowledge); a rollback or recover drops them, so the redelivery is accepted. Otherwise the
     * message is acknowledged on receive, or after onMessage returns, and the id is recorded then.
     */
    static final class ReplayState {
        final boolean holdUntilCommit;
        final boolean ackOnContextAcknowledge;
        private final java.util.List<io.mle.core.PendingReplayMark> pending = new java.util.ArrayList<>();

        ReplayState(boolean transacted, boolean contextClientAck) {
            this.holdUntilCommit = transacted || contextClientAck;
            this.ackOnContextAcknowledge = contextClientAck;
        }

        // A lock rather than synchronized, so listener threads (virtual ones too) never hold a monitor here.
        private final java.util.concurrent.locks.ReentrantLock lock = new java.util.concurrent.locks.ReentrantLock();

        void add(io.mle.core.PendingReplayMark mark) {
            lock.lock();
            try {
                pending.add(mark);
            } finally {
                lock.unlock();
            }
        }

        void remove(io.mle.core.PendingReplayMark mark) {
            lock.lock();
            try {
                pending.remove(mark);
            } finally {
                lock.unlock();
            }
        }

        java.util.List<io.mle.core.PendingReplayMark> drain() {
            lock.lock();
            try {
                java.util.List<io.mle.core.PendingReplayMark> out = java.util.List.copyOf(pending);
                pending.clear();
                return out;
            } finally {
                lock.unlock();
            }
        }
    }

    private static ReplayState stateFor(Object o) {
        try {
            if (o instanceof JMSContext c) {
                int mode = c.getSessionMode();
                return new ReplayState(mode == JMSContext.SESSION_TRANSACTED, mode == JMSContext.CLIENT_ACKNOWLEDGE);
            }
            if (o instanceof Session s) {
                return new ReplayState(s.getTransacted(), false);
            }
        } catch (JMSException | RuntimeException e) {
            // fall through: record ids on receive
        }
        return new ReplayState(false, false);
    }

    static boolean isWrapped(Object o) {
        return o != null && Proxy.isProxyClass(o.getClass()) && Proxy.getInvocationHandler(o) instanceof MleJmsProxy;
    }

    static Object unwrap(Object o) {
        return isWrapped(o) ? ((MleJmsProxy) Proxy.getInvocationHandler(o)).target : o;
    }

    static Object wrap(Object target, MleJmsCodec codec, JMSContext context) {
        return wrap(target, codec, context, null);
    }

    static Object wrap(Object target, MleJmsCodec codec, JMSContext context, ReplayState replay) {
        return wrap(target, codec, context, replay, null);
    }

    static Object wrap(Object target, MleJmsCodec codec, JMSContext context, ReplayState replay,
                       Destination consumerDestination) {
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
        return Proxy.newProxyInstance(cl, visible, new MleJmsProxy(target, codec, context,
                replay != null ? replay : (target instanceof Session || target instanceof JMSContext ? stateFor(target) : null),
                consumerDestination));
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

        // ---- message ids of AFTER_PROCESSING routes: record on commit, drop on rollback ----
        if (replay != null && (target instanceof Session || target instanceof JMSContext)) {
            switch (name) {
                case "commit" -> replay.drain().forEach(codec.protector()::confirmProcessed);
                case "acknowledge" -> {
                    if (replay.ackOnContextAcknowledge) replay.drain().forEach(codec.protector()::confirmProcessed);
                }
                case "rollback", "recover", "close" -> replay.drain();
                default -> { }
            }
        }

        // ---- inbound ----
        if (result instanceof Message m && name.startsWith("receive")) {
            if (target instanceof MessageConsumer) {
                received(codec.unprotectDeferred(m, consumerDestination));
                return m;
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
            boolean consumer = result instanceof MessageConsumer || result instanceof JMSConsumer;
            ReplayState childState = consumer ? replay : null;
            Destination subscribedTo = consumer && args != null && args.length > 0 && args[0] instanceof Destination d ? d : null;
            return wrap(result, codec, ctx, childState, subscribedTo);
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
        return new UnprotectingListener(l, codec, replay, consumerDestination);
    }

    /** A message handed over by receive(): record now unless the session commits later. */
    private void received(io.mle.core.PendingReplayMark mark) {
        if (mark == null) return;
        if (replay != null && replay.holdUntilCommit) {
            replay.add(mark);
        } else {
            codec.protector().confirmProcessed(mark); // acknowledged on receive
        }
    }

    private Message unprotectRuntime(Message m) {
        try {
            received(codec.unprotectDeferred(m, consumerDestination));
            return m;
        } catch (JMSException e) {
            throw runtime(e);
        }
    }

    private static JMSRuntimeException runtime(JMSException e) {
        return new JMSRuntimeException(e.getMessage(), e.getErrorCode(), e);
    }

    private record UnprotectingListener(MessageListener delegate, MleJmsCodec codec, ReplayState replay,
                                        Destination consumerDestination) implements MessageListener {
        @Override
        public void onMessage(Message message) {
            io.mle.core.PendingReplayMark mark;
            try {
                mark = codec.unprotectDeferred(message, consumerDestination);
            } catch (JMSException e) {
                // Thrown so the provider redelivers / dead-letters instead of handing over ciphertext.
                throw runtime(e);
            }
            boolean hold = mark != null && replay != null && replay.holdUntilCommit;
            if (hold) {
                replay.add(mark); // before onMessage: the listener may commit inside it
            }
            try {
                delegate.onMessage(message);
            } catch (RuntimeException | Error e) {
                if (hold) replay.remove(mark);
                throw e;
            }
            if (mark != null && !hold) {
                codec.protector().confirmProcessed(mark); // acknowledged when onMessage returns
            }
        }
    }
}

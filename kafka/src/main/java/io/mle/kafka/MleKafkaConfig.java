package io.mle.kafka;

import io.mle.core.PayloadProtector;
import java.lang.reflect.InvocationTargetException;
import java.util.Map;
import java.util.function.Supplier;
import org.apache.kafka.common.KafkaException;
import org.apache.kafka.common.config.ConfigException;

/**
 * Kafka client config keys understood by {@link MleSerializer} and {@link MleDeserializer}.
 *
 * <p>Put them next to the normal producer/consumer properties.
 */
public final class MleKafkaConfig {

    /** A {@link PayloadProtector} instance (Map/Properties value). Takes precedence over {@link #PROTECTOR_SUPPLIER_CLASS}. */
    public static final String PROTECTOR = "mle.protector";

    /**
     * Class name of a {@code Supplier<PayloadProtector>} with a public no-arg constructor, for setups
     * where only strings can be passed (e.g. a properties file).
     */
    public static final String PROTECTOR_SUPPLIER_CLASS = "mle.protector.supplier.class";

    /** Serializer that turns the value into bytes before it is protected. Default: ByteArraySerializer. */
    public static final String VALUE_SERIALIZER_DELEGATE = "mle.value.serializer.delegate";
    /** Deserializer that reads the bytes after they are unprotected. Default: ByteArrayDeserializer. */
    public static final String VALUE_DESERIALIZER_DELEGATE = "mle.value.deserializer.delegate";
    /** Same for record keys, when {@code MleSerializer} is used as key serializer. */
    public static final String KEY_SERIALIZER_DELEGATE = "mle.key.serializer.delegate";
    public static final String KEY_DESERIALIZER_DELEGATE = "mle.key.deserializer.delegate";

    /**
     * Extra per-client switch ("true"/"false", default true). Protection happens only when this is
     * true AND {@link PayloadProtector#isEnabled()} is true.
     */
    public static final String ENABLED = "mle.enabled";

    /**
     * Consumer side: {@code reject} fails null values (tombstones), which cannot be signed, so a producer
     * with write access cannot delete compacted keys unnoticed. Default {@code allow}, for compacted topics.
     */
    public static final String TOMBSTONES = "mle.tombstones";

    /** Record header that marks a protected value. Value: {@link #HEADER_VALUE}. */
    public static final String HEADER = "mle-protected";
    public static final String KEY_HEADER = "mle-key-protected";
    public static final String HEADER_VALUE = "jose";

    /**
     * Consumer-side record header that {@link MleDeserializer} adds when the topic's route records message
     * ids only after processing: the id still to record. Any such header arriving from the broker is
     * removed first. See {@link MleKafkaReplay}.
     */
    public static final String PENDING_REPLAY_HEADER = "mle-replay-pending";

    private MleKafkaConfig() {}

    @SuppressWarnings("unchecked")
    static PayloadProtector protector(Map<String, ?> configs) {
        Object direct = configs.get(PROTECTOR);
        if (direct instanceof PayloadProtector p) {
            return p;
        }
        if (direct != null) {
            throw new ConfigException(PROTECTOR, direct, "must be a " + PayloadProtector.class.getName());
        }
        Object supplier = configs.get(PROTECTOR_SUPPLIER_CLASS);
        if (supplier == null) {
            throw new ConfigException("Set either '" + PROTECTOR + "' or '" + PROTECTOR_SUPPLIER_CLASS + "'");
        }
        Object instance = newInstance(supplier, PROTECTOR_SUPPLIER_CLASS);
        if (!(instance instanceof Supplier<?> s) || !(s.get() instanceof PayloadProtector)) {
            throw new ConfigException(PROTECTOR_SUPPLIER_CLASS, supplier, "must be a Supplier<PayloadProtector>");
        }
        return ((Supplier<PayloadProtector>) instance).get();
    }

    static boolean enabled(Map<String, ?> configs) {
        Object v = configs.get(ENABLED);
        return v == null || Boolean.parseBoolean(v.toString().trim());
    }

    static Object newInstance(Object classOrInstance, String key) {
        try {
            if (classOrInstance instanceof Class<?> c) {
                return c.getDeclaredConstructor().newInstance();
            }
            if (classOrInstance instanceof String name) {
                ClassLoader cl = Thread.currentThread().getContextClassLoader();
                if (cl == null) cl = MleKafkaConfig.class.getClassLoader();
                return Class.forName(name.trim(), true, cl).getDeclaredConstructor().newInstance();
            }
            return classOrInstance; // already an instance
        } catch (ClassNotFoundException | NoSuchMethodException | InstantiationException
                 | IllegalAccessException | InvocationTargetException e) {
            throw new KafkaException("Cannot create '" + key + "' from " + classOrInstance, e);
        }
    }
}

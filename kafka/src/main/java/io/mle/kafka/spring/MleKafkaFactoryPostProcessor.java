package io.mle.kafka.spring;

import io.mle.core.PayloadProtector;
import io.mle.kafka.MleDeserializer;
import io.mle.kafka.MleKafkaConfig;
import io.mle.kafka.MleSerializer;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Supplier;
import org.apache.kafka.clients.consumer.ConsumerConfig;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.common.serialization.Deserializer;
import org.apache.kafka.common.serialization.Serializer;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.kafka.config.AbstractKafkaListenerContainerFactory;
import org.springframework.kafka.listener.AbstractMessageListenerContainer;
import org.springframework.kafka.listener.BatchInterceptor;
import org.springframework.kafka.listener.CompositeRecordInterceptor;
import org.springframework.kafka.listener.RecordInterceptor;
import io.mle.kafka.MleKafkaReplay;
import org.springframework.kafka.core.DefaultKafkaConsumerFactory;
import org.springframework.kafka.core.DefaultKafkaProducerFactory;
import org.springframework.kafka.support.serializer.ErrorHandlingDeserializer;

/**
 * Wraps the value (de)serializer of every Spring Kafka producer/consumer factory with
 * {@link MleSerializer}/{@link MleDeserializer}, keeping the application's own (de)serializer as the
 * delegate. Keys are left alone: encrypting keys would break partitioning and compaction.
 *
 * <p>Also adds {@link MleReplayInterceptor} to listener container factories and containers (next to
 * any interceptor already set), so message ids of {@code AFTER_PROCESSING} routes are recorded when
 * the listener succeeds.
 */
public class MleKafkaFactoryPostProcessor implements BeanPostProcessor {

    private final ObjectProvider<PayloadProtector> protector;

    public MleKafkaFactoryPostProcessor(ObjectProvider<PayloadProtector> protector) {
        this.protector = protector;
    }

    @Override
    public Object postProcessAfterInitialization(Object bean, String beanName) {
        if (bean instanceof AbstractKafkaListenerContainerFactory<?, ?, ?> factory) {
            PayloadProtector p = protector.getIfAvailable();
            if (p != null) addReplayInterceptor(factory, p);
            return bean;
        }
        if (bean instanceof AbstractMessageListenerContainer<?, ?> container) {
            PayloadProtector p = protector.getIfAvailable();
            if (p != null) addReplayInterceptor(container, p);
            return bean;
        }
        if (!(bean instanceof DefaultKafkaProducerFactory) && !(bean instanceof DefaultKafkaConsumerFactory)) {
            return bean; // check the type first: resolving the protector here for every bean would recurse
        }
        PayloadProtector p = protector.getIfAvailable();
        if (p == null) {
            return bean;
        }
        if (bean instanceof DefaultKafkaProducerFactory<?, ?> pf) {
            wrapProducer(pf, p);
        } else if (bean instanceof DefaultKafkaConsumerFactory<?, ?> cf) {
            wrapConsumer(cf, p);
        }
        return bean;
    }

    static <K, V> void wrapProducer(DefaultKafkaProducerFactory<K, V> pf, PayloadProtector p) {
        Map<String, Object> updates = new HashMap<>();
        updates.put(MleKafkaConfig.PROTECTOR, p);
        Supplier<Serializer<V>> supplier = pf.getValueSerializerSupplier();
        Serializer<V> sample = supplier == null ? null : supplier.get();
        if (sample != null) {
            if (!(sample instanceof MleSerializer)) {
                pf.setValueSerializerSupplier(() -> new MleSerializer<>(supplier.get(), p));
            }
        } else {
            Object configured = pf.getConfigurationProperties().get(ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG);
            if (!isMle(configured, MleSerializer.class)) {
                updates.put(ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG, MleSerializer.class);
                if (configured != null) updates.put(MleKafkaConfig.VALUE_SERIALIZER_DELEGATE, configured);
            }
        }
        pf.updateConfigs(updates);
    }

    static <K, V> void wrapConsumer(DefaultKafkaConsumerFactory<K, V> cf, PayloadProtector p) {
        Map<String, Object> updates = new HashMap<>();
        updates.put(MleKafkaConfig.PROTECTOR, p);
        Deserializer<V> instance = cf.getValueDeserializer();
        if (instance != null) {
            // An ErrorHandlingDeserializer instance does not expose its delegate, so it gets wrapped
            // from the outside: decrypt failures then surface from poll() instead of going to the DLT.
            // Configure it by class name (see below) to keep DLT routing.
            if (!(instance instanceof MleDeserializer)) {
                cf.setValueDeserializer(new MleDeserializer<>(instance, p));
            }
        } else {
            Map<String, Object> props = cf.getConfigurationProperties();
            Object configured = props.get(ConsumerConfig.VALUE_DESERIALIZER_CLASS_CONFIG);
            if (isMle(configured, ErrorHandlingDeserializer.class)) {
                // Keep ErrorHandlingDeserializer outermost so decryption failures go to the error handler.
                Object inner = props.get(ErrorHandlingDeserializer.VALUE_DESERIALIZER_CLASS);
                if (!isMle(inner, MleDeserializer.class)) {
                    updates.put(ErrorHandlingDeserializer.VALUE_DESERIALIZER_CLASS, MleDeserializer.class);
                    if (inner != null) updates.put(MleKafkaConfig.VALUE_DESERIALIZER_DELEGATE, inner);
                }
            } else if (!isMle(configured, MleDeserializer.class)) {
                updates.put(ConsumerConfig.VALUE_DESERIALIZER_CLASS_CONFIG, MleDeserializer.class);
                if (configured != null) updates.put(MleKafkaConfig.VALUE_DESERIALIZER_DELEGATE, configured);
            }
        }
        cf.updateConfigs(updates);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    static void addReplayInterceptor(AbstractKafkaListenerContainerFactory factory, PayloadProtector p) {
        MleReplayInterceptor mle = new MleReplayInterceptor<>(new MleKafkaReplay(p));
        factory.setRecordInterceptor(combineRecord(factory.getRecordInterceptor(), mle));
        factory.setBatchInterceptor(combineBatch(factory.getBatchInterceptor(), mle));
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    static void addReplayInterceptor(AbstractMessageListenerContainer container, PayloadProtector p) {
        MleReplayInterceptor mle = new MleReplayInterceptor<>(new MleKafkaReplay(p));
        container.setRecordInterceptor(combineRecord(container.getRecordInterceptor(), mle));
        container.setBatchInterceptor(combineBatch(container.getBatchInterceptor(), mle));
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private static RecordInterceptor combineRecord(RecordInterceptor existing, MleReplayInterceptor mle) {
        if (existing == null) return mle;
        if (existing instanceof MleReplayInterceptor) return existing;
        return new CompositeRecordInterceptor(existing, mle);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private static BatchInterceptor combineBatch(BatchInterceptor existing, MleReplayInterceptor mle) {
        if (existing == null) return mle;
        if (existing instanceof MleReplayInterceptor) return existing;
        return new org.springframework.kafka.listener.CompositeBatchInterceptor(existing, mle);
    }

    private static boolean isMle(Object configured, Class<?> type) {
        if (configured instanceof Class<?> c) return type.isAssignableFrom(c);
        if (configured instanceof String s) return s.trim().equals(type.getName());
        return false;
    }
}

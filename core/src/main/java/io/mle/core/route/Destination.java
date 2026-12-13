package io.mle.core.route;

import java.net.URI;
import java.util.Locale;
import java.util.Objects;

/**
 * Where a payload is going to or coming from: a Kafka topic, a JMS queue or topic, an HTTP URL
 * (client side) or an HTTP request path (server side). The transports build one per message and
 * hand it to the {@link io.mle.core.PayloadProtector}, which picks the {@link Route} for it.
 *
 * @param kind what kind of destination this is
 * @param name topic or queue name, normalized URL ({@code scheme://host[:port]/path}, no query), or path
 */
public record Destination(Kind kind, String name) {

    /** Destination kinds. The value in brackets is the key used in route configuration. */
    public enum Kind {
        /** Kafka topic ({@code kafka-topic}). */
        KAFKA_TOPIC,
        /** JMS queue, IBM MQ or Solace ({@code jms-queue}). */
        JMS_QUEUE,
        /** JMS topic ({@code jms-topic}). */
        JMS_TOPIC,
        /** URL an HTTP client calls ({@code url}). Query string and fragment are dropped. */
        HTTP_URL,
        /** Request path an HTTP server receives, without the context path ({@code path}). */
        HTTP_PATH
    }

    public Destination {
        Objects.requireNonNull(kind, "kind");
        Objects.requireNonNull(name, "name");
    }

    public static Destination kafkaTopic(String topic) {
        return new Destination(Kind.KAFKA_TOPIC, topic);
    }

    public static Destination jmsQueue(String queue) {
        return new Destination(Kind.JMS_QUEUE, queue);
    }

    public static Destination jmsTopic(String topic) {
        return new Destination(Kind.JMS_TOPIC, topic);
    }

    public static Destination httpPath(String path) {
        return new Destination(Kind.HTTP_PATH, path == null || path.isEmpty() ? "/" : path);
    }

    public static Destination url(String url) {
        return url(URI.create(url));
    }

    /** Normalizes to {@code scheme://host[:port]/path}: lower-case scheme and host, default ports and query dropped. */
    public static Destination url(URI uri) {
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
        int port = uri.getPort();
        boolean defaultPort = port == -1 || ("https".equals(scheme) && port == 443) || ("http".equals(scheme) && port == 80);
        String path = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
        return new Destination(Kind.HTTP_URL, scheme + "://" + host + (defaultPort ? "" : ":" + port) + path);
    }

    @Override
    public String toString() {
        return kind + ":" + name;
    }
}

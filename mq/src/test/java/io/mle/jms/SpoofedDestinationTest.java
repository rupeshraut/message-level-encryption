package io.mle.jms;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.mle.core.MleException;
import io.mle.core.PayloadProtector;
import io.mle.core.key.KeyProvider;
import io.mle.core.key.KeyProviders;
import io.mle.core.route.Destination;
import io.mle.core.route.Route;
import io.mle.core.route.Routes;
import jakarta.jms.JMSException;
import jakarta.jms.Queue;
import jakarta.jms.TextMessage;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.apache.activemq.artemis.jms.client.ActiveMQQueue;
import org.junit.jupiter.api.Test;

/**
 * The route of an inbound JMS message comes from the queue the consumer reads, not from the message's
 * JMSDestination header, which a sender can set (IBM MQ RFH2) to borrow another queue's route.
 */
class SpoofedDestinationTest {

    static final Map<String, KeyProvider> NET = KeyProviders.generateTestNetwork("hub", "payments", "ledger");

    final PayloadProtector hub = PayloadProtector.builder().keyProvider(NET.get("hub")).routes(Routes.builder()
            .route(Route.jmsQueue("PAYMENTS.IN").acceptFrom("payments-sig-*"))
            .route(Route.jmsQueue("LEDGER.IN").acceptFrom("ledger-sig-*").bindDestination(false))
            .build()).build();
    final MleJmsCodec codec = new MleJmsCodec(hub);

    @Test
    void headerClaimingAnotherQueueDoesNotChangeTheRoute() throws Exception {
        PayloadProtector ledger = PayloadProtector.builder().keyProvider(NET.get("ledger")).build();
        Queue payments = new ActiveMQQueue("PAYMENTS.IN");
        TextMessage m = textMessage();
        m.setText(ledger.protect(Destination.jmsQueue("LEDGER.IN"), "forged".getBytes(StandardCharsets.UTF_8)));
        m.setJMSDestination(new ActiveMQQueue("LEDGER.IN")); // what the sender claims

        assertThatThrownBy(() -> codec.unprotectDeferred(m, payments)) // where it really arrived
                .isInstanceOf(JMSException.class)
                .cause().isInstanceOf(MleException.class)
                .extracting("reason").isIn(MleException.Reason.SENDER_NOT_ALLOWED, MleException.Reason.MISDIRECTED);
        assertThat(m.getText()).doesNotContain("forged");
    }

    /** Minimal in-memory TextMessage: text, string properties and JMSDestination. */
    private static TextMessage textMessage() {
        Map<String, Object> state = new java.util.HashMap<>();
        return (TextMessage) java.lang.reflect.Proxy.newProxyInstance(TextMessage.class.getClassLoader(),
                new Class<?>[] {TextMessage.class}, (proxy, method, args) -> switch (method.getName()) {
                    case "setText" -> state.put("text", args[0]);
                    case "getText" -> state.get("text");
                    case "clearBody" -> state.remove("text");
                    case "setJMSDestination" -> state.put("dest", args[0]);
                    case "getJMSDestination" -> state.get("dest");
                    case "getStringProperty" -> state.get("p:" + args[0]);
                    case "setStringProperty" -> state.put("p:" + args[0], args[1]);
                    case "getJMSMessageID" -> "ID:test";
                    case "getBody" -> state.get("text");
                    case "hashCode" -> System.identityHashCode(proxy);
                    case "equals" -> proxy == args[0];
                    default -> null;
                });
    }
}

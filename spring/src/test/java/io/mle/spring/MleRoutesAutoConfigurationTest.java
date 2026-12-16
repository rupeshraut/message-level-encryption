package io.mle.spring;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JWEObject;
import io.mle.core.InboundPolicy;
import io.mle.core.MleException;
import io.mle.core.PayloadProtector;
import io.mle.core.key.KeyProvider;
import io.mle.core.key.KeyProviders;
import io.mle.core.route.Destination;
import io.mle.core.route.Route;
import io.mle.core.route.Routes;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

class MleRoutesAutoConfigurationTest {

    static final Map<String, KeyProvider> NET = KeyProviders.generateTestNetwork("hub", "payments", "ledger");
    static final byte[] MESSAGE = "{}".getBytes(UTF_8);

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(MleAutoConfiguration.class))
            .withBean(KeyProvider.class, () -> NET.get("hub"));

    @Test
    void routesFromProperties() {
        runner.withPropertyValues(
                "mle.routes[0].match.kafka-topic=payments.request",
                "mle.routes[0].encrypt-to=payments-enc-t1",
                "mle.routes[1].match.kafka-topic=payments.response",
                "mle.routes[1].accept-from=payments-sig-*",
                "mle.routes[2].match.jms-queue=LEDGER.*",
                "mle.routes[2].encrypt-to=ledger-enc-t1",
                "mle.routes[3].match.url=https://ledger.partner.com/**",
                "mle.routes[3].encrypt-to=ledger-enc-t1",
                "mle.routes[4].match.path=/audit/**",
                "mle.routes[4].enabled=false",
                "mle.routes[5].match.jms-topic=EVENTS",
                "mle.routes[5].inbound-policy=optional",
                "mle.reply.keys[0].signer=payments-sig-*",
                "mle.reply.keys[0].encrypt-to=ledger-enc-t1"
        ).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            PayloadProtector p = ctx.getBean(PayloadProtector.class);
            assertThat(ctx.getBean(Routes.class).routes()).hasSize(6);
            assertThat(kid(p.protect(Destination.kafkaTopic("payments.request"), MESSAGE))).isEqualTo("payments-enc-t1");
            assertThat(kid(p.protect(Destination.jmsQueue("LEDGER.REQ"), MESSAGE))).isEqualTo("ledger-enc-t1");
            assertThat(kid(p.protect(Destination.url("https://ledger.partner.com/x"), MESSAGE))).isEqualTo("ledger-enc-t1");
            assertThat(p.isEnabled(Destination.httpPath("/audit/1"))).isFalse();
            assertThat(p.inboundPolicy(Destination.jmsTopic("EVENTS"))).isEqualTo(InboundPolicy.OPTIONAL);
            assertThat(ctx.getBean(Routes.class).explicitReplyKey("payments-sig-9")).isEqualTo("ledger-enc-t1");

            String fromLedger = PayloadProtector.builder().keyProvider(NET.get("ledger")).build()
                    .protect(Destination.kafkaTopic("payments.response"), MESSAGE);
            assertThatThrownBy(() -> p.unprotectWithHeaders(Destination.kafkaTopic("payments.response"), fromLedger))
                    .isInstanceOf(MleException.class).extracting("reason")
                    .isEqualTo(MleException.Reason.SENDER_NOT_ALLOWED);
        });
    }

    @Test
    void routeNeedsExactlyOneMatch() {
        runner.withPropertyValues("mle.routes[0].match.kafka-topic=a", "mle.routes[0].match.url=https://x/**")
                .run(ctx -> assertThat(ctx).hasFailed().getFailure().rootCause()
                        .hasMessageContaining("mle.routes[0].match needs exactly one"));
    }

    @Test
    void routesBeanFromTheApplicationWins() {
        runner.withBean(Routes.class, () -> Routes.builder()
                        .route(Route.kafkaTopic("**").encryptTo("ledger-enc-t1")).build())
                .withPropertyValues("mle.routes[0].match.kafka-topic=x", "mle.routes[0].encrypt-to=payments-enc-t1")
                .run(ctx -> assertThat(kid(ctx.getBean(PayloadProtector.class)
                        .protect(Destination.kafkaTopic("x"), MESSAGE))).isEqualTo("ledger-enc-t1"));
    }

    @Test
    void noRoutesKeepsSinglePartnerBehaviour() {
        runner.run(ctx -> assertThat(ctx.getBean(PayloadProtector.class).routes().routes()).isEmpty());
    }

    private static String kid(String jwe) throws Exception {
        return JWEObject.parse(jwe).getHeader().getKeyID();
    }
}

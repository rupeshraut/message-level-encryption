package io.mle.jms;

import com.solacesystems.jms.SolConnectionFactory;
import com.solacesystems.jms.SolJmsUtility;
import jakarta.jms.ConnectionFactory;
import com.github.dockerjava.api.model.Ulimit;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.condition.DisabledIfSystemProperty;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/**
 * Real Solace PubSub+ Standard broker; queues are created on demand (dynamic durables).
 * Needs a Docker host that allows a 1M open-files limit; skip with -Dmle.skip.solace=true.
 */
@Testcontainers(disabledWithoutDocker = true)
@DisabledIfSystemProperty(named = "mle.skip.solace", matches = "true")
class SolaceIT extends JmsScenarios {

    @Container
    static final GenericContainer<?> SOLACE = new GenericContainer<>(
            System.getProperty("mle.solace.image", "solace/solace-pubsub-standard:latest"))
            .withEnv("username_admin_globalaccesslevel", "admin")
            .withEnv("username_admin_password", "admin")
            .withEnv("system_scaling_maxconnectioncount", "100")
            .withSharedMemorySize(1024L * 1024 * 1024)
            // Solace refuses to start unless the hard open-files limit is at least 524288.
            .withCreateContainerCmdModifier(cmd -> cmd.getHostConfig()
                    .withUlimits(List.of(new Ulimit("nofile", 2448L, 1048576L), new Ulimit("core", -1L, -1L))))
            .withExposedPorts(55555)
            .waitingFor(Wait.forLogMessage(".*Primary Virtual Router is now active.*", 1)
                    .withStartupTimeout(Duration.ofMinutes(3)));

    @Override
    ConnectionFactory rawFactory() {
        try {
            SolConnectionFactory cf = SolJmsUtility.createConnectionFactory();
            cf.setHost("tcp://" + SOLACE.getHost() + ":" + SOLACE.getMappedPort(55555));
            cf.setVPN("default");
            cf.setUsername("default");
            cf.setPassword("default");
            cf.setDynamicDurables(true);
            cf.setDirectTransport(false);
            cf.setConnectRetries(30);
            cf.setReconnectRetryWaitInMillis(1000);
            return cf;
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    String queueName() {
        return "mle/test/q1";
    }
}

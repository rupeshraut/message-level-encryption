// JMS transport for IBM MQ and Solace (and any Jakarta JMS 3.x provider): wraps the ConnectionFactory
// so every send is protected and every receive is unprotected. No Spring needed; optional Spring
// Boot 4 auto-configuration wraps ConnectionFactory beans.
plugins { id("mle.java-library") }

description = "JMS (IBM MQ, Solace) message level encryption (JWS/JWE)"

dependencies {
    api(project(":core"))

    compileOnly(platform(libs.spring.boot.dependencies))
    compileOnly("jakarta.jms:jakarta.jms-api")
    compileOnly("org.springframework:spring-jms")
    compileOnly("org.springframework.boot:spring-boot-autoconfigure")

    testImplementation(testFixtures(project(":core")))
    testImplementation(platform(libs.spring.boot.dependencies))
    testImplementation("jakarta.jms:jakarta.jms-api")
    testImplementation("org.springframework:spring-jms")
    testImplementation("org.springframework.boot:spring-boot-autoconfigure")
    testImplementation("org.springframework.boot:spring-boot-test")
    testImplementation("org.apache.activemq:artemis-jakarta-server")
    testImplementation("org.apache.activemq:artemis-jakarta-client")
    testImplementation(libs.ibm.mq.jakarta.client)
    testImplementation(libs.solace.jms.jakarta)
    testImplementation("org.testcontainers:testcontainers-junit-jupiter")
    testRuntimeOnly(libs.slf4j.simple)
}

// Forward -Dmle.* switches (e.g. -Dmle.skip.solace=true, -Dmle.ibmmq.image=...) to the tests.
tasks.withType<Test>().configureEach {
    System.getProperties().stringPropertyNames().filter { it.startsWith("mle.") }
        .forEach { systemProperty(it, System.getProperty(it)) }
}

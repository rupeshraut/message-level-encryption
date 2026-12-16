// Kafka transport: MleSerializer/MleDeserializer wrap any Kafka (de)serializer (no Spring needed),
// plus optional Spring Kafka / Spring Boot 4 auto-configuration.
plugins { id("mle.java-library") }

description = "Kafka message level encryption (JWS/JWE) via wrapping serializers"

dependencies {
    api(project(":core"))

    compileOnly(platform(libs.spring.boot.dependencies))
    compileOnly("org.apache.kafka:kafka-clients")
    compileOnly("org.springframework.kafka:spring-kafka")
    compileOnly("org.springframework.boot:spring-boot-autoconfigure")

    testImplementation(testFixtures(project(":core")))
    testImplementation(platform(libs.spring.boot.dependencies))
    testImplementation("org.apache.kafka:kafka-clients")
    testImplementation("org.springframework.kafka:spring-kafka")
    testImplementation("org.springframework.boot:spring-boot-autoconfigure")
    testImplementation("org.springframework.boot:spring-boot-test")
    testImplementation("org.testcontainers:testcontainers-junit-jupiter")
    testImplementation("org.testcontainers:testcontainers-kafka")
    testRuntimeOnly(libs.slf4j.simple)
}

// Spring Boot 4 auto-configuration that builds the core PayloadProtector from mle.* properties.
// Transport modules (rest, mq, kafka) order their own auto-config after io.mle.spring.MleAutoConfiguration.
plugins { id("mle.java-library") }

description = "Spring Boot auto-configuration for message level encryption"

dependencies {
    api(project(":core"))

    compileOnly(platform(libs.spring.boot.dependencies))
    compileOnly("org.springframework.boot:spring-boot-autoconfigure")
    compileOnly("org.springframework.data:spring-data-redis") // only for mle.replay.store=redis
    annotationProcessor(platform(libs.spring.boot.dependencies))
    annotationProcessor("org.springframework.boot:spring-boot-configuration-processor")
    annotationProcessor("org.springframework.boot:spring-boot-autoconfigure-processor")

    testImplementation(platform(libs.spring.boot.dependencies))
    testImplementation("org.springframework.boot:spring-boot-autoconfigure")
    testImplementation("org.springframework.boot:spring-boot-test")
    testImplementation("org.springframework.data:spring-data-redis")
    testImplementation("com.h2database:h2")
}

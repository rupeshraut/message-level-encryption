// Targets Spring Boot 4.x / Spring Framework 7 (decided by Rupesh 2026-12-12).
// REST transport: servlet filter (no Spring), JDK HttpClient helpers (no Spring),
// Spring client interceptor and Spring Boot auto-configuration (both optional).
plugins {
    id("mle.java-library")
}

dependencies {
    api(project(":core"))

    // Framework dependencies are optional: users bring the ones they use.
    compileOnly(libs.jakarta.servlet.api)
    compileOnly(platform(libs.spring.boot.dependencies))
    compileOnly("org.springframework:spring-web")
    compileOnly("org.springframework.boot:spring-boot-autoconfigure")
    annotationProcessor(platform(libs.spring.boot.dependencies))
    annotationProcessor("org.springframework.boot:spring-boot-configuration-processor")

    testImplementation(platform(libs.spring.boot.dependencies))
    testImplementation(libs.jakarta.servlet.api)
    testImplementation("org.springframework:spring-web")
    testImplementation("org.springframework:spring-test")
    testImplementation("org.springframework.boot:spring-boot-autoconfigure")
    testImplementation("org.springframework.boot:spring-boot-test")
    testImplementation("tools.jackson.core:jackson-databind")
    testImplementation(project(":spring"))
    testImplementation("org.apache.tomcat.embed:tomcat-embed-core")
}

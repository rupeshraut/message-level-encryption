plugins {
    id("mle.java-library")
    `java-test-fixtures` // SoftHsm helper, shared with the spring module tests
}

description = "Framework-agnostic JWS/JWE payload protection built on Nimbus JOSE+JWT"

dependencies {
    api(libs.nimbus.jose.jwt)
    implementation(libs.slf4j.api)
    testRuntimeOnly(libs.slf4j.simple)
    testImplementation(platform(libs.spring.boot.dependencies))
    testImplementation("com.h2database:h2")
}

// HSM tests (io.mle.core.key.hsm) run against SoftHSM2 when it is installed (apt install softhsm2,
// brew install softhsm) and are skipped otherwise. The test writes the token config at this path.
tasks.test {
    environment("SOFTHSM2_CONF", layout.buildDirectory.file("softhsm/softhsm2.conf").get().asFile.absolutePath)
}

// Keep the test fixtures out of the published artifacts.
(components["java"] as AdhocComponentWithVariants).apply {
    withVariantsFromConfiguration(configurations["testFixturesApiElements"]) { skip() }
    withVariantsFromConfiguration(configurations["testFixturesRuntimeElements"]) { skip() }
}

plugins {
    id("mle.java-library")
    `java-test-fixtures` // virtual-thread and SoftHsm helpers, shared with the other modules' tests
}

description = "Framework-agnostic JWS/JWE payload protection built on Nimbus JOSE+JWT"

dependencies {
    api(libs.nimbus.jose.jwt)
    implementation(libs.slf4j.api)
    testRuntimeOnly(libs.slf4j.simple)
    testImplementation(platform(libs.spring.boot.dependencies))
    testImplementation("com.h2database:h2")
    testImplementation(libs.bcpkix)
}

// HSM tests run against SoftHSM2 when it is installed (apt install softhsm2, brew install softhsm) and are
// skipped otherwise. The tests write the token config at this path.
tasks.test {
    environment("SOFTHSM2_CONF", layout.buildDirectory.file("softhsm/softhsm2.conf").get().asFile.absolutePath)
}

// The test fixtures (io.mle.testing) are shared with the other modules' tests only:
// keep them out of the published Maven artifact.
(components["java"] as AdhocComponentWithVariants).apply {
    withVariantsFromConfiguration(configurations["testFixturesApiElements"]) { skip() }
    withVariantsFromConfiguration(configurations["testFixturesRuntimeElements"]) { skip() }
}

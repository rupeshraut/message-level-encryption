plugins {
    id("mle.java-library")
    `java-test-fixtures`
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

// Pkcs11KeyStoreTest runs against SoftHSM 2 when it is installed; the token config lives in build/.
tasks.test {
    environment("SOFTHSM2_CONF", layout.buildDirectory.file("softhsm/softhsm2.conf").get().asFile.path)
}

// The test fixtures (io.mle.testing: virtual-thread helpers) are shared with the other modules' tests only:
// keep them out of the published Maven artifact.
val javaComponent = components["java"] as AdhocComponentWithVariants
listOf("testFixturesApiElements", "testFixturesRuntimeElements").forEach {
    javaComponent.withVariantsFromConfiguration(configurations[it]) { skip() }
}

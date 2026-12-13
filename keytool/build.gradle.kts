// mle-keytool: generates and imports keys as JWKS for message level encryption.
// Run: ./gradlew :keytool:installDist && keytool/build/install/mle-keytool/bin/mle-keytool help
plugins {
    id("mle.java-library")
    application
}

description = "CLI that generates and imports MLE key pairs as JWKS"

dependencies {
    implementation(project(":core"))
    implementation(libs.bcpkix)
    runtimeOnly(libs.slf4j.simple)
}

application {
    mainClass = "io.mle.keytool.MleKeytool"
    applicationName = "mle-keytool"
}

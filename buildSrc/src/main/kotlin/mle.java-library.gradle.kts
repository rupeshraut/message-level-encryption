// Convention plugin applied by every module: plugins { id("mle.java-library") }
plugins {
    `java-library`
    `maven-publish`
}

val libs = extensions.getByType<VersionCatalogsExtension>().named("libs")
fun lib(alias: String) = libs.findLibrary(alias).get()

java {
    withSourcesJar()
    withJavadocJar()
}

tasks.withType<JavaCompile>().configureEach {
    options.release = 17
    options.encoding = "UTF-8"
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Xlint:-processing", "-Xlint:-serial", "-parameters"))
}

tasks.withType<Javadoc>().configureEach {
    (options as StandardJavadocDocletOptions).addBooleanOption("Xdoclint:none", true)
}

dependencies {
    testImplementation(platform(lib("junit-bom")))
    testImplementation(lib("junit-jupiter"))
    testImplementation(lib("assertj-core"))
    testRuntimeOnly(lib("junit-platform-launcher"))
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
}

// The library is compiled for Java 17 (release 17 above) whatever JDK runs Gradle. To run the tests on
// another installed JDK, e.g. the 17 baseline or 25:  ./gradlew test -PtestJava=17
// Gradle finds JDKs in the usual places; add others with -Porg.gradle.java.installations.paths=/path/to/jdk
providers.gradleProperty("testJava").orNull?.let { version ->
    tasks.withType<Test>().configureEach {
        javaLauncher = javaToolchains.launcherFor { languageVersion = JavaLanguageVersion.of(version) }
    }
}

publishing {
    publications { create<MavenPublication>("maven") { from(components["java"]) } }
}

rootProject.name = "message-level-encryption"

// Modules are included only when their folder exists, so each module can be added independently.
listOf("core", "spring", "rest", "mq", "kafka", "keytool")
    .filter { file(it).resolve("build.gradle.kts").isFile }
    .forEach { include(it) }

dependencyResolutionManagement {
    repositories { mavenCentral() }
}

// JMH benchmarks are opt-in so the normal build never resolves or runs them:
//   ./gradlew -Pbenchmarks :benchmarks:jmh
if (providers.gradleProperty("benchmarks").isPresent) {
    include("benchmarks")
}

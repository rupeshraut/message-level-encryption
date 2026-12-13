rootProject.name = "message-level-encryption"

// Modules are included only when their folder exists, so each module can be added independently.
listOf("core", "spring", "rest", "mq", "kafka", "keytool")
    .filter { file(it).resolve("build.gradle.kts").isFile }
    .forEach { include(it) }

dependencyResolutionManagement {
    repositories { mavenCentral() }
}

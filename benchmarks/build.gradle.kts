// Opt-in JMH benchmarks: included only with -Pbenchmarks (see settings.gradle.kts).
plugins {
    java
    id("me.champeau.jmh") version "0.7.3"
}

description = "JMH benchmarks for PayloadProtector protect/unprotect"


tasks.withType<JavaCompile>().configureEach {
    options.release = 17
    options.encoding = "UTF-8"
}

dependencies {
    jmh(project(":core"))
}

jmh {
    jmhVersion = "1.37"
    // Defaults; override from the command line, for example:
    //   ./gradlew -Pbenchmarks :benchmarks:jmh -Pjmh.includes=ProtectorBenchmark.unprotect
    providers.gradleProperty("jmh.includes").orNull?.let { includes = listOf(it) }
    fork = 1
    warmupIterations = 3
    warmup = "2s"
    iterations = 5
    timeOnIteration = "2s"
    benchmarkMode = listOf("avgt")
    timeUnit = "us"
    resultFormat = "JSON"
    failOnError = true
}

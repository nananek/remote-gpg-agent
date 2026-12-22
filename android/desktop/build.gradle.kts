import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.serialization)
}

// Linux desktop app (milestone 1: storage layer only; UI comes later).
// Secrets live in the Secret Service via java-keyring; nothing secret is
// ever written to a plain file.
kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    implementation(project(":shared"))
    implementation(libs.java.keyring)
    implementation(libs.kotlinx.serialization.json)

    testImplementation(libs.junit)
}

tasks.withType<Test>().configureEach {
    useJUnit()
}

// Reproducible dependency resolution: the exact resolved versions
// (including transitives) are pinned in gradle.lockfile.
dependencyLocking {
    lockAllConfigurations()
}

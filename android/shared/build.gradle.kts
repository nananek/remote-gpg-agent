import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.serialization)
}

// Pure-JVM code shared by the Android app and the Linux desktop app:
// crypto (OpenPGP / vault / device envelope) and the approval API client.
// Nothing in this module may reference Android APIs.
kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    implementation(libs.bouncycastle.prov)
    implementation(libs.bouncycastle.pg)
    implementation(libs.okhttp)
    implementation(libs.kotlinx.coroutines.core)
    implementation(libs.kotlinx.serialization.json)

    testImplementation(libs.junit)
    testImplementation(libs.okhttp.mockwebserver)
}

tasks.withType<Test>().configureEach {
    // The crypto tests run on the JVM with BouncyCastle and need no device.
    useJUnit()
}

// Reproducible dependency resolution: the exact resolved versions
// (including transitives) are pinned in gradle.lockfile.
dependencyLocking {
    lockAllConfigurations()
}

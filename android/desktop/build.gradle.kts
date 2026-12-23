import org.jetbrains.compose.desktop.application.dsl.TargetFormat
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.compose.multiplatform)
}

// Linux デスクトップアプリ。秘密は Secret Service（java-keyring）に置き、
// 画面は Compose Multiplatform。解錠は OS の login keyring に委ねる。
kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    implementation(project(":shared"))
    implementation(libs.java.keyring)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.coroutines.core)
    implementation(libs.bouncycastle.prov)
    implementation(libs.bouncycastle.pg)
    implementation(compose.desktop.currentOs)
    implementation(compose.material3)

    testImplementation(libs.junit)
    testImplementation(libs.okhttp.mockwebserver)
}

tasks.withType<Test>().configureEach {
    useJUnit()
}

compose.desktop {
    application {
        mainClass = "work.chromoly.rga.desktop.MainKt"
        nativeDistributions {
            targetFormats(TargetFormat.Deb)
            packageName = "remote-gpg-agent"
            // 既定値は 0.4.0 とし、配布ワークフローから -PrgaVersion=<版> で上書きする。
            packageVersion = providers.gradleProperty("rgaVersion").orElse("0.4.0").get()
        }
    }
}

// Reproducible dependency resolution: the exact resolved versions
// (including transitives) are pinned in gradle.lockfile.
dependencyLocking {
    lockAllConfigurations()
}

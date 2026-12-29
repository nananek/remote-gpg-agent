import java.util.Properties
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
    // On the classpath but applied only when the file it reads exists.
    alias(libs.plugins.google.services) apply false
}

/**
 * google-services turns app/google-services.json into Firebase resources and
 * fails the build when it is missing. It is committed (public config), but a
 * checkout without it must still build: push is simply not initialised.
 */
if (file("google-services.json").isFile) {
    apply(plugin = "com.google.gms.google-services")
}

/** Release signing material lives outside the tree (see docs/android.md). */
val keystorePropertiesFile = System.getenv("RGA_KEYSTORE_PROPERTIES")
    ?.let { file(it) }
    ?: file("${System.getProperty("user.home")}/.config/remote-gpg-agent/android-keystore.properties")

val keystoreProperties = Properties().apply {
    if (keystorePropertiesFile.isFile) {
        keystorePropertiesFile.inputStream().use { load(it) }
    }
}

android {
    namespace = "work.chromoly.rga"
    compileSdk = 37

    defaultConfig {
        applicationId = "work.chromoly.rga"
        minSdk = 29
        targetSdk = 36
        versionCode = 18
        versionName = "0.5.0"
    }

    if (keystoreProperties.isNotEmpty()) {
        signingConfigs {
            create("release") {
                storeFile = file(keystoreProperties.getProperty("storeFile"))
                storePassword = keystoreProperties.getProperty("storePassword")
                keyAlias = keystoreProperties.getProperty("keyAlias")
                keyPassword = keystoreProperties.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            if (keystoreProperties.isNotEmpty()) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    buildFeatures {
        compose = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        resources.excludes += setOf("META-INF/versions/9/OSGI-INF/MANIFEST.MF", "META-INF/*.md")
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    implementation(project(":shared"))
    implementation(project(":openpgp-api"))
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.fragment)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.ui.graphics)
    implementation(libs.compose.ui.tooling.preview)
    implementation(libs.compose.material3)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.okhttp)
    implementation(libs.bouncycastle.prov)
    implementation(libs.bouncycastle.pg)
    implementation(libs.androidx.browser)
    implementation(libs.androidx.biometric)
    implementation(libs.firebase.messaging)

    testImplementation(libs.junit)
}

tasks.withType<Test>().configureEach {
    // The crypto tests run on the JVM with BouncyCastle and need no device.
    useJUnit()
}

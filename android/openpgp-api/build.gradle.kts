plugins {
    alias(libs.plugins.android.library)
}

// open-keychain/openpgp-api の必要ファイルだけを同梱したベンダーモジュール。
// 出典とライセンスは android/openpgp-api/README.md と LICENSE、THIRD_PARTY_NOTICES.md を参照。
android {
    namespace = "org.openintents.openpgp"
    compileSdk = 37

    defaultConfig {
        minSdk = 29
    }

    buildFeatures {
        aidl = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

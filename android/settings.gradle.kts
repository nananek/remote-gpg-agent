pluginManagement {
    repositories {
        // Google の Maven は Android 系の group だけに限定する。そうしないと
        // JetBrains Compose の解決でも dl.google.com へ問い合わせてしまい、
        // 到達できない環境で TLS 失敗になる。
        google {
            content {
                includeGroupByRegex("androidx\\..*")
                includeGroupByRegex("com\\.android(\\..*)?")
                includeGroupByRegex("com\\.google\\..*")
            }
        }
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google {
            content {
                includeGroupByRegex("androidx\\..*")
                includeGroupByRegex("com\\.android(\\..*)?")
                includeGroupByRegex("com\\.google\\..*")
            }
        }
        mavenCentral()
    }
}

rootProject.name = "rga-android"

include(":app")
include(":openpgp-api")

include(":shared")
include(":desktop")

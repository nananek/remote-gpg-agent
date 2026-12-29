package work.chromoly.rga

/**
 * OpenKeychain は nananek/open-keychain フォーク（versionName に "-nananek"）を前提にする。
 * 純関数にしておき、端末なしの JVM テストで判定を固定する。
 */
object OpenKeychainVersion {
    const val PACKAGE = "org.sufficientlysecure.keychain"

    data class Status(val ok: Boolean, val message: String = "", val versionName: String = "")

    fun evaluate(installed: Boolean, versionName: String?): Status {
        if (!installed) {
            return Status(
                ok = false,
                message = "OpenKeychain（nananek フォーク）をインストールしてください",
            )
        }
        val version = versionName?.trim().orEmpty()
        if (!version.contains("-nananek")) {
            return Status(
                ok = false,
                message = "OpenKeychain は nananek/open-keychain フォーク版が必要です" +
                    "（インストール版: ${version.ifEmpty { "不明" }}）",
                versionName = version,
            )
        }
        return Status(ok = true, versionName = version)
    }
}

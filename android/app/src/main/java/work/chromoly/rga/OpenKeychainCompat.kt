package work.chromoly.rga

import android.content.Context

/** OpenKeychain のインストールと nananek フォーク版かを PackageManager から確認する。 */
object OpenKeychainCompat {
    fun resolve(context: Context): OpenKeychainVersion.Status {
        val info = runCatching {
            @Suppress("DEPRECATION")
            context.packageManager.getPackageInfo(OpenKeychainVersion.PACKAGE, 0)
        }.getOrNull()
        return OpenKeychainVersion.evaluate(info != null, info?.versionName)
    }
}

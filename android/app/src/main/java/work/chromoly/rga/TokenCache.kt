package work.chromoly.rga

import android.content.Context
import java.io.File

/** OpenKeychain に渡す署名対象・挑戦文の一時ファイル。cacheDir の専用ディレクトリに置く。 */
object TokenCache {
    private const val DIR = "token-signer"

    fun dir(context: Context): File = File(context.cacheDir, DIR).apply { mkdirs() }

    fun file(context: Context, name: String): File =
        File(dir(context), name).also { if (it.exists()) it.delete() }

    /** 前回のプロセス終了などで残った孤児ファイルを掃除する。 */
    fun cleanupAll(context: Context) {
        runCatching {
            val directory = File(context.cacheDir, DIR)
            if (directory.exists()) directory.listFiles()?.forEach { it.deleteRecursively() }
        }
    }
}

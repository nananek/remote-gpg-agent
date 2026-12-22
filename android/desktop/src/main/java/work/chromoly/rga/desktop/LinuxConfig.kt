package work.chromoly.rga.desktop

import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions

/**
 * 秘密でない設定だけを置くファイル（~/.config/remote-gpg-agent/linux.json）。
 * トークン・秘密鍵・fetchToken は絶対にここへ書かない（保管は
 * LinuxDeviceStore / Secret Service の役目）。権限は 600 に固定する。
 */
@Serializable
data class LinuxConfig(
    val serverUrl: String = "",
) {
    companion object {
        private val json = Json { ignoreUnknownKeys = true; prettyPrint = true }

        fun defaultPath(): Path =
            Path.of(System.getProperty("user.home"), ".config", "remote-gpg-agent", "linux.json")

        /**
         * 設定を読む。ファイルが無い・シンボリックリンクである・内容の JSON が
         * 壊れている場合は例外にせずデフォルトを返す（壊れた設定で起動が
         * クラッシュループするのを避けるため）。読み取り自体の IO エラーは
         * 例外として伝える。
         */
        fun load(path: Path = defaultPath()): LinuxConfig {
            // シンボリックリンクは辿らない。
            if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) return LinuxConfig()
            val text = Files.readString(path)
            return try {
                json.decodeFromString(serializer(), text)
            } catch (e: SerializationException) {
                LinuxConfig()
            } catch (e: IllegalArgumentException) {
                // Json の構文エラーは IllegalArgumentException 側で出ることがある。
                LinuxConfig()
            }
        }

        /**
         * 設定を書く。一時ファイルへ書いてから rename で差し替える原子的
         * 書き換えにし、一時ファイルの権限 600 は内容を書く前に設定する。
         * 差し替え先がシンボリックリンクでも、rename がリンク自体を
         * 置き換えるのでリンク先へは書かない。親ディレクトリは 700 にする。
         */
        fun save(config: LinuxConfig, path: Path = defaultPath()) {
            val parent = path.parent
            if (parent != null) {
                Files.createDirectories(
                    parent,
                    PosixFilePermissions.asFileAttribute(OWNER_RWX),
                )
                Files.setPosixFilePermissions(parent, OWNER_RWX)
            }
            val dir = parent ?: Path.of(".")
            val temp = Files.createTempFile(
                dir,
                path.fileName.toString(),
                ".tmp",
                PosixFilePermissions.asFileAttribute(OWNER_ONLY),
            )
            try {
                // 権限は createTempFile の属性で既に 600。内容を書く前に明示もする。
                Files.setPosixFilePermissions(temp, OWNER_ONLY)
                Files.writeString(temp, json.encodeToString(serializer(), config))
                try {
                    Files.move(
                        temp,
                        path,
                        StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING,
                    )
                } catch (e: AtomicMoveNotSupportedException) {
                    Files.move(temp, path, StandardCopyOption.REPLACE_EXISTING)
                }
                Files.setPosixFilePermissions(path, OWNER_ONLY)
            } catch (e: IOException) {
                runCatching { Files.deleteIfExists(temp) }
                throw e
            }
        }

        private val OWNER_ONLY = PosixFilePermissions.fromString("rw-------")
        private val OWNER_RWX = PosixFilePermissions.fromString("rwx------")
    }
}

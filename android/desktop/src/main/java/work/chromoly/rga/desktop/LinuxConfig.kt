package work.chromoly.rga.desktop

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.nio.file.Files
import java.nio.file.Path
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

        fun load(path: Path = defaultPath()): LinuxConfig {
            if (!Files.isRegularFile(path)) return LinuxConfig()
            return json.decodeFromString(serializer(), Files.readString(path))
        }

        fun save(config: LinuxConfig, path: Path = defaultPath()) {
            val parent = path.parent
            if (parent != null) Files.createDirectories(parent)
            if (!Files.exists(path)) {
                Files.createFile(path, PosixFilePermissions.asFileAttribute(OWNER_ONLY))
            }
            Files.writeString(path, json.encodeToString(serializer(), config))
            Files.setPosixFilePermissions(path, OWNER_ONLY)
        }

        private val OWNER_ONLY = PosixFilePermissions.fromString("rw-------")
    }
}

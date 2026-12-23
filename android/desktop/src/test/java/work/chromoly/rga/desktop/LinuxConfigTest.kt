package work.chromoly.rga.desktop

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions

class LinuxConfigTest {

    @Test
    fun saveAndLoadRoundTripsWithOwnerOnlyPermissions() {
        val dir = Files.createTempDirectory("rga-linux-config")
        val path = dir.resolve("linux.json")
        LinuxConfig.save(LinuxConfig(serverUrl = "https://example.ts.net"), path)
        assertEquals("https://example.ts.net", LinuxConfig.load(path).serverUrl)
        assertEquals(
            PosixFilePermissions.fromString("rw-------"),
            Files.getPosixFilePermissions(path),
        )
        // 秘密の置き場所ではないので、トークンらしい項目は含まれない。
        assertFalse(Files.readString(path).contains("token"))
    }

    @Test
    fun loadReturnsDefaultWhenFileIsMissing() {
        val dir = Files.createTempDirectory("rga-linux-config-missing")
        assertEquals(LinuxConfig(), LinuxConfig.load(dir.resolve("linux.json")))
    }

    @Test
    fun loadReturnsDefaultWhenJsonIsCorrupt() {
        val dir = Files.createTempDirectory("rga-linux-config-corrupt")
        val path = dir.resolve("linux.json")
        Files.writeString(path, "{ this is not json")
        // 壊れた設定で起動がクラッシュループしないよう、例外でなくデフォルト。
        assertEquals(LinuxConfig(), LinuxConfig.load(path))
    }

    @OptIn(ExperimentalSerializationApi::class)
    @Test
    fun schemaHasOnlyServerUrl() {
        // 型・スキーマの時点で守る: LinuxConfig の項目は serverUrl だけであり、
        // トークンを入れる余地が無いことをシリアライザの定義で固定する。
        val names = LinuxConfig.serializer().descriptor.let { d ->
            (0 until d.elementsCount).map { d.getElementName(it) }
        }
        assertEquals(listOf("serverUrl"), names)
        val dir = Files.createTempDirectory("rga-linux-config-schema")
        val path = dir.resolve("linux.json")
        LinuxConfig.save(LinuxConfig(serverUrl = "https://example.ts.net"), path)
        val keys = Json.parseToJsonElement(Files.readString(path)).jsonObject.keys
        assertEquals(setOf("serverUrl"), keys)
    }

    @Test
    fun saveTightensParentDirectoryAndLeavesNoTempFile() {
        val base = Files.createTempDirectory("rga-linux-config-atomic")
        val dir = base.resolve("remote-gpg-agent")
        val path = dir.resolve("linux.json")
        LinuxConfig.save(LinuxConfig(serverUrl = "https://example.ts.net"), path)
        assertEquals(
            PosixFilePermissions.fromString("rwx------"),
            Files.getPosixFilePermissions(dir),
        )
        Files.list(dir).use { entries ->
            assertEquals(listOf("linux.json"), entries.toList().map { it.fileName.toString() })
        }
    }

    @Test
    fun symlinksAreNotFollowed() {
        val dir = Files.createTempDirectory("rga-linux-config-symlink")
        val target = dir.resolve("target.json")
        LinuxConfig.save(LinuxConfig(serverUrl = "https://example.ts.net"), target)
        val link = dir.resolve("linux.json")
        Files.createSymbolicLink(link, target)
        // load はリンクを辿らずデフォルトを返す。
        assertEquals(LinuxConfig(), LinuxConfig.load(link))
        // save はリンク先へ書かず、リンク自体を通常ファイルへ置き換える。
        LinuxConfig.save(LinuxConfig(serverUrl = "https://other.ts.net"), link)
        assertFalse(Files.isSymbolicLink(link))
        assertEquals("https://other.ts.net", LinuxConfig.load(link).serverUrl)
        assertEquals("https://example.ts.net", LinuxConfig.load(target).serverUrl)
        assertTrue(Files.isRegularFile(link))
    }
}

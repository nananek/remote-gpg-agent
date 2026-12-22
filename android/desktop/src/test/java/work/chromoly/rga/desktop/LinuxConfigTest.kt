package work.chromoly.rga.desktop

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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
}

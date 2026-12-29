package work.chromoly.rga

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class OpenKeychainVersionTest {

    @Test
    fun `missing package asks for the nananek fork`() {
        val status = OpenKeychainVersion.evaluate(installed = false, versionName = null)
        assertFalse(status.ok)
        assertTrue(status.message.contains("OpenKeychain（nananek フォーク）をインストール"))
    }

    @Test
    fun `non nananek version is rejected with a warning`() {
        val status = OpenKeychainVersion.evaluate(installed = true, versionName = "6.0.1")
        assertFalse(status.ok)
        assertTrue(status.message.contains("nananek/open-keychain"))
        assertTrue(status.message.contains("6.0.1"))
    }

    @Test
    fun `nananek fork version is accepted`() {
        val status = OpenKeychainVersion.evaluate(installed = true, versionName = "6.0.1-nananek.3")
        assertTrue(status.ok)
        assertEquals("6.0.1-nananek.3", status.versionName)
        assertEquals("", status.message)
    }

    @Test
    fun `missing version name is not treated as a fork`() {
        assertFalse(OpenKeychainVersion.evaluate(installed = true, versionName = null).ok)
        assertFalse(OpenKeychainVersion.evaluate(installed = true, versionName = "").ok)
    }
}

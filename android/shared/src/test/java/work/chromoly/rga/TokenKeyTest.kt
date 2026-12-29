package work.chromoly.rga

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import work.chromoly.rga.crypto.ParsedPublicKey
import work.chromoly.rga.crypto.keyIdFromFingerprint
import work.chromoly.rga.crypto.keyIdToLong
import work.chromoly.rga.crypto.parsePublicKey
import work.chromoly.rga.crypto.tokenKeyProofMessage
import java.io.File

class TokenKeyTest {

    private fun publicKeyFixture(): String =
        javaClass.classLoader!!.getResourceAsStream("openpgpjs-public.asc")!!
            .readBytes().toString(Charsets.UTF_8)

    @Test
    fun `proof message is the normalized 5 line UTF-8 contract`() {
        val msg = tokenKeyProofMessage(
            challengeId = "ch-123",
            nonceB64 = "bm9uY2U=",
            fingerprint = "545d85bcc13c9f858a5eb93723885269fe9ce0bc",
            keyId = "23885269fe9ce0bc",
        )
        val expected = listOf(
            "rga-token-key:v1",
            "ch-123",
            "bm9uY2U=",
            "545D85BCC13C9F858A5EB93723885269FE9CE0BC",
            "23885269FE9CE0BC",
        ).joinToString("\n")
        assertEquals(expected, String(msg, Charsets.UTF_8))
        assertTrue(msg.last() != '\n'.code.toByte())
        assertEquals(5, msg.count { it == '\n'.code.toByte() } + 1)
    }

    @Test
    fun `key id is derived from the last 16 hex digits`() {
        val fpr = "545D85BCC13C9F858A5EB93723885269FE9CE0BC"
        assertEquals("23885269FE9CE0BC", keyIdFromFingerprint(fpr))
        assertEquals("23885269FE9CE0BC", keyIdFromFingerprint(fpr.lowercase()))
        assertThrows(IllegalArgumentException::class.java) { keyIdFromFingerprint("not-a-fingerprint") }
    }

    @Test
    fun `key id converts to unsigned 64 bit long`() {
        val expected = java.lang.Long.parseUnsignedLong("F123456789ABCDEF", 16)
        assertEquals(expected, keyIdToLong("f123456789abcdef"))
        assertThrows(IllegalArgumentException::class.java) { keyIdToLong("1234") }
    }

    @Test
    fun `parses the openpgpjs public key fixture`() {
        val parsed = parsePublicKey(publicKeyFixture())
        val expectedFpr = File("../../internal/e2e/testdata/openpgpjs-fingerprint.txt").readText().trim().uppercase()
        assertEquals(
            ParsedPublicKey(
                fingerprint = expectedFpr,
                keyId = expectedFpr.takeLast(16),
                primaryUserId = "Fixture User <fixture@example.com>",
            ),
            parsed,
        )
    }

    @Test
    fun `rejects anything that is not exactly one key ring`() {
        val one = publicKeyFixture()
        assertThrows(IllegalArgumentException::class.java) {
            parsePublicKey(one + "\n" + one)
        }
        assertThrows(IllegalArgumentException::class.java) {
            parsePublicKey("not a pgp key")
        }
    }
}

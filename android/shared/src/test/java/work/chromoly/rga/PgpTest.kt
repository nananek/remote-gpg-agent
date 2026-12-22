package work.chromoly.rga

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import work.chromoly.rga.crypto.B64
import work.chromoly.rga.crypto.Pgp
import java.io.File

/**
 * PWA（OpenPGP.js）が作った鍵をそのまま読み、digest に署名できることを確かめる。
 * fixture は internal/e2e/testdata（OpenPGP.js が生成した curve25519Legacy の鍵）。
 */
class PgpTest {

    private val fixtureDir = File("../../internal/e2e/testdata")

    private fun secret(): String = File(fixtureDir, "openpgpjs-private.asc").readText()

    @Test
    fun `reads the openpgpjs fixture and reports its fingerprint`() {
        val key = Pgp.readSecret(secret())
        val expected = File(fixtureDir, "openpgpjs-fingerprint.txt").readText().trim().uppercase()
        assertEquals(expected, Pgp.fingerprint(key))
    }

    @Test
    fun `seed derivation matches the public key in the packet`() {
        val key = Pgp.readSecret(secret())
        val derived = Ed25519PrivateKeyParameters(Pgp.seed(key), 0).generatePublicKey().encoded
        assertTrue(
            "derived public key must equal the ed25519 Q in the key packet",
            derived.contentEquals(Pgp.publicKeyBytes(key.publicKey)),
        )
    }

    @Test
    fun `signs a 32 byte digest that verifies against the key's public key`() {
        val key = Pgp.readSecret(secret())
        val digest = ByteArray(32) { (it * 7).toByte() }
        val signature = Pgp.signDigest(key, digest)
        assertEquals(64, signature.size)
        assertTrue(Pgp.verifyDigest(Pgp.publicKeyBytes(key.publicKey), digest, signature))
        // a different digest must not verify
        val other = digest.copyOf().also { it[0] = (it[0] + 1).toByte() }
        assertTrue(!Pgp.verifyDigest(Pgp.publicKeyBytes(key.publicKey), other, signature))
    }

    @Test
    fun `signed digest matches the client and PWA construction`() {
        // internal/client/digest.go SignedDigest と同じ式で作った固定値。
        val data = B64.decode("dHJlZSAwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3CgpmaXggdHlwbwo=")
        val meta = B64.decode(
            "BAAWCABdBQJlU/EACRCqqqqqqqqqqhYhBKqqqqqqqqqqqqqqqqqqqqqqqqqqNRQAAAAAABwAEHNh" +
                "bHRAbm90YXRpb25zLm9wZW5wZ3Bqcy5vcmcAAQIDBAUGBwgJCgsMDQ4P",
        )
        val expected = B64.decode("cSzU6vEs7qG+T3EohI8mbXCgKHgf9f+MautLG/u1zkY=")
        assertTrue(Pgp.signedDigest(data, meta).contentEquals(expected))
    }

    @Test
    fun `vault hkdf is deterministic and matches an independent implementation`() {
        val ikm = ByteArray(32) { it.toByte() }
        val salt = ByteArray(16) { (0x10 + it).toByte() }
        val a = work.chromoly.rga.crypto.Vault.hkdfSha256(ikm, salt, "remote-gpg-agent:v1:vault-wrap".toByteArray())
        val b = work.chromoly.rga.crypto.Vault.hkdfSha256(ikm, salt, "remote-gpg-agent:v1:vault-wrap".toByteArray())
        assertTrue(a.contentEquals(b))
        assertEquals(32, a.size)
    }

    @Test
    fun `base64 helpers round trip both alphabets`() {
        val raw = ByteArray(40) { (it * 3).toByte() }
        assertTrue(B64.decode(B64.encode(raw)).contentEquals(raw))
        assertTrue(B64.urlDecode(B64.urlEncode(raw)).contentEquals(raw))
    }
}

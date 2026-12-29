package work.chromoly.rga

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import work.chromoly.rga.crypto.B64
import work.chromoly.rga.data.Api
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest

class ApiTokenTest {

    private fun url(server: MockWebServer) = server.url("/").toString().trimEnd('/')

    private fun tempFile(): File =
        File(Files.createTempDirectory("rga-api-test").toFile(), "data.bin")

    @Test
    fun `token key challenge and registration follow the API contract`() = runBlocking {
        val server = MockWebServer()
        server.start()
        try {
            server.enqueue(
                MockResponse().setResponseCode(200).setBody(
                    """{"challengeId":"ch-1","nonceB64":"bm9uY2U=","expiresAt":"2026-01-01T00:00:00Z"}""",
                ),
            )
            server.enqueue(
                MockResponse().setResponseCode(200).setBody(
                    """{"keyId":"23885269FE9CE0BC","fingerprint":"545D85BCC13C9F858A5EB93723885269FE9CE0BC","signer":"token"}""",
                ),
            )
            val api = Api(url(server)).apply { token = "dev-token" }
            val challenge = api.tokenKeyChallenge()
            assertEquals("ch-1", challenge.challengeId)
            assertEquals("bm9uY2U=", challenge.nonceB64)
            val info = api.registerTokenKey(
                challengeId = challenge.challengeId,
                label = "Fixture User <fixture@example.com>",
                publicKeyArmored = "PUBLIC",
                proofArmored = "PROOF",
            )
            assertEquals("23885269FE9CE0BC", info.keyId)
            assertEquals("token", info.signer)

            val first = server.takeRequest()
            assertEquals("POST", first.method)
            assertEquals("/api/v1/token-keys/challenge", first.path)
            assertEquals("android", first.getHeader("x-rga-client"))
            assertEquals("Bearer dev-token", first.getHeader("authorization"))
            assertEquals("{}", first.body.readUtf8())

            val second = server.takeRequest()
            assertEquals("POST", second.method)
            assertEquals("/api/v1/token-keys", second.path)
            val body = Json.parseToJsonElement(second.body.readUtf8()).jsonObject
            assertEquals("ch-1", body["challengeId"]!!.jsonPrimitive.content)
            assertEquals("Fixture User <fixture@example.com>", body["label"]!!.jsonPrimitive.content)
            assertEquals("PUBLIC", body["publicKeyArmored"]!!.jsonPrimitive.content)
            assertEquals("PROOF", body["proofArmored"]!!.jsonPrimitive.content)
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun `armored signature is posted to the sign endpoint`() = runBlocking {
        val server = MockWebServer()
        server.start()
        try {
            server.enqueue(MockResponse().setResponseCode(200).setBody("""{"ok":true}"""))
            val api = Api(url(server)).apply { token = "dev-token" }
            api.signArmored("req-9", "-----BEGIN PGP SIGNATURE-----\nX\n-----END PGP SIGNATURE-----")
            val req = server.takeRequest()
            assertEquals("POST", req.method)
            assertEquals("/api/v1/requests/req-9/sign", req.path)
            val body = Json.parseToJsonElement(req.body.readUtf8()).jsonObject
            assertTrue(body["signatureArmored"]!!.jsonPrimitive.content.contains("BEGIN PGP SIGNATURE"))
            assertFalse(body.containsKey("signatureB64"))
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun `requestDataToFile verifies size and sha256 and deletes mismatches`() = runBlocking {
        val data = ByteArray(200_000) { (it * 13).toByte() }
        val sha = B64.hex(MessageDigest.getInstance("SHA-256").digest(data))
        val server = MockWebServer()
        server.start()
        try {
            server.enqueue(MockResponse().setResponseCode(200).setBody(okio.Buffer().write(data)))
            val api = Api(url(server)).apply { token = "dev-token" }
            val dest = tempFile()
            api.requestDataToFile("req-1", dest, data.size, sha.lowercase())
            assertArrayEquals(data, dest.readBytes())
            val req = server.takeRequest()
            assertEquals("/api/v1/requests/req-1/data", req.path)
            assertEquals("Bearer dev-token", req.getHeader("authorization"))

            // size mismatch
            server.enqueue(MockResponse().setResponseCode(200).setBody(okio.Buffer().write(data)))
            val badSize = tempFile()
            assertThrows(java.io.IOException::class.java) {
                runBlocking { api.requestDataToFile("req-2", badSize, data.size + 1, sha) }
            }
            assertFalse(badSize.exists())

            // sha256 mismatch
            server.enqueue(MockResponse().setResponseCode(200).setBody(okio.Buffer().write(data)))
            val badSha = tempFile()
            assertThrows(java.io.IOException::class.java) {
                runBlocking { api.requestDataToFile("req-3", badSha, data.size, "00".repeat(32)) }
            }
            assertFalse(badSha.exists())
        } finally {
            server.shutdown()
        }
    }
}

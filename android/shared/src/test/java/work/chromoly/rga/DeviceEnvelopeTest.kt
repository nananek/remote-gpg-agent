package work.chromoly.rga

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import work.chromoly.rga.crypto.B64
import work.chromoly.rga.crypto.DeviceEnvelope
import work.chromoly.rga.crypto.DevicePayload
import java.security.KeyFactory
import java.security.spec.PKCS8EncodedKeySpec

/**
 * PWA（WebCrypto）が包んだブロブを、アプリ（JCA）が開けなければ端末登録は通らない。
 * ここでは Node の WebCrypto で実際に作った fixture を復号して、実装をまたいだ
 * 互換（ECDH P-256 → HKDF-SHA256 → AES-256-GCM、salt=32×0、info=rga-device-wrap:v1）
 * を固定する。
 */
class DeviceEnvelopeTest {

    private fun fixture(): Pair<String, DevicePayload> {
        val raw = javaClass.classLoader!!.getResourceAsStream("device-blob.json")?.readBytes()
            ?: error("device-blob.json がありません")
        val obj = Json.parseToJsonElement(String(raw, Charsets.UTF_8)).jsonObject
        val pkcs8 = B64.urlDecode(obj["pkcs8"]!!.jsonPrimitive.content)
        val blob = obj["blob"]!!.jsonPrimitive.content
        val key = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(pkcs8))
        val plain = DeviceEnvelope.decrypt(blob, key)
        return plain to Json { ignoreUnknownKeys = true }.decodeFromString(DevicePayload.serializer(), plain)
    }

    @Test
    fun `opens a blob sealed by the PWA`() {
        val (plain, payload) = fixture()
        assertTrue("plaintext should carry the keys", plain.contains("\"keys\""))
        assertEquals(1, payload.keys.size)
        assertEquals("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", payload.keys[0].fingerprint)
        assertTrue(payload.keys[0].secret.contains("BEGIN PGP PRIVATE KEY BLOCK"))
    }
}

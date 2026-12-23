package work.chromoly.rga.desktop

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import work.chromoly.rga.crypto.B64
import work.chromoly.rga.crypto.DevicePayload
import work.chromoly.rga.crypto.StoredDevice
import work.chromoly.rga.crypto.StoredKey
import work.chromoly.rga.data.ApiException
import work.chromoly.rga.data.DeviceBlob
import work.chromoly.rga.desktop.store.FakeSecretBackend
import work.chromoly.rga.desktop.store.LinuxDeviceStore
import java.io.IOException

class EnrollmentCoreTest {

    private val deviceId = "devicelongid123456"
    private val fetchToken = "f".repeat(40)
    private val deviceToken = "d".repeat(40)

    private fun payloadJson(): String {
        val payload = DevicePayload(
            v = 1,
            token = deviceToken,
            keys = listOf(
                StoredKey(
                    fingerprint = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    label = "personal",
                    secret = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nfake\n-----END PGP PRIVATE KEY BLOCK-----",
                    revocation = "",
                ),
            ),
        )
        return Json { encodeDefaults = true }.encodeToString(DevicePayload.serializer(), payload)
    }

    private fun spkiFromEnrollUrl(url: String): ByteArray {
        val marker = "#device="
        val index = url.indexOf(marker)
        assertTrue("URL に #device= がある: $url", index >= 0)
        return B64.urlDecode(url.substring(index + marker.length))
    }

    @Test
    fun parseReturnCodeAcceptsValidFormat() {
        val parsed = parseDeviceReturnCode("  $deviceId.$fetchToken  ")
        assertEquals(deviceId, parsed?.deviceId)
        assertEquals(fetchToken, parsed?.fetchToken)
        // Android の regex と同じ 16..32 / 32..64。
        assertEquals(
            "devicelongid123456",
            parseDeviceReturnCode("devicelongid123456.${"f".repeat(32)}")?.deviceId,
        )
        assertEquals(
            "a".repeat(32),
            parseDeviceReturnCode("${"a".repeat(32)}.${"b".repeat(64)}")?.deviceId,
        )
    }

    @Test
    fun parseReturnCodeRejectsInvalidFormats() {
        assertNull(parseDeviceReturnCode(""))
        assertNull(parseDeviceReturnCode(deviceId))
        assertNull(parseDeviceReturnCode("$deviceId."))
        assertNull(parseDeviceReturnCode(".$fetchToken"))
        assertNull(parseDeviceReturnCode("short.$fetchToken"))
        assertNull(parseDeviceReturnCode("$deviceId.short"))
        assertNull(parseDeviceReturnCode("${"a".repeat(33)}.$fetchToken"))
        assertNull(parseDeviceReturnCode("$deviceId.${"f".repeat(65)}"))
        assertNull(parseDeviceReturnCode("$deviceId.$fetchToken.extra"))
        assertNull(parseDeviceReturnCode("$deviceId.${"f".repeat(40)}!"))
        assertNull(parseDeviceReturnCode("$deviceId.${"f".repeat(40)} with space"))
    }

    @Test
    fun completeDecryptsAndSavesBlobSealedToGeneratedKey() = runBlocking {
        val backend = FakeSecretBackend()
        val store = LinuxDeviceStore(backend)
        var spki: ByteArray? = null
        var requestedDeviceId: String? = null
        var requestedToken: String? = null
        val core = EnrollmentCore(store) { _ ->
            DeviceBlobFetcher { id, token ->
                requestedDeviceId = id
                requestedToken = token
                if (token != fetchToken) throw ApiException("HTTP 401", 401)
                val key = spki ?: error("SPKI が未取得")
                DeviceBlob(label = "android", blobB64 = TestDeviceEnvelope.seal(key, payloadJson()))
            }
        }
        val url = core.begin("https://example.ts.net/")
        assertTrue(url.startsWith("https://example.ts.net/#device="))
        spki = spkiFromEnrollUrl(url)

        val device = core.complete("$deviceId.$fetchToken")
        assertEquals(deviceId, requestedDeviceId)
        assertEquals(fetchToken, requestedToken)
        assertEquals(StoredDevice(deviceId, deviceToken, payloadJsonKeys()), device)
        assertEquals(device, store.load())
        assertEquals(
            setOf(LinuxDeviceStore.SERVICE to LinuxDeviceStore.ACCOUNT),
            backend.items.keys,
        )
        val savedJson = backend.items.values.single()
        assertTrue(savedJson.contains(deviceToken))
        assertTrue(savedJson.contains("BEGIN PGP PRIVATE KEY BLOCK"))
    }

    private fun payloadJsonKeys(): List<StoredKey> =
        listOf(
            StoredKey(
                fingerprint = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                label = "personal",
                secret = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nfake\n-----END PGP PRIVATE KEY BLOCK-----",
                revocation = "",
            ),
        )

    @Test
    fun wrongFetchTokenPropagatesAndSavesNothing() = runBlocking {
        val backend = FakeSecretBackend()
        val store = LinuxDeviceStore(backend)
        val core = EnrollmentCore(store) { _ ->
            DeviceBlobFetcher { _, token ->
                if (token != fetchToken) throw ApiException("HTTP 401", 401)
                DeviceBlob(label = "android", blobB64 = "")
            }
        }
        core.begin("https://example.ts.net")
        val error = runCatching { core.complete("$deviceId.${"x".repeat(40)}") }.exceptionOrNull()
        assertTrue("ApiException が伝播する: $error", error is ApiException)
        assertEquals(401, (error as ApiException).code)
        assertTrue(backend.items.isEmpty())
        assertNull(store.load())
    }

    @Test
    fun fetchFailurePropagatesAndSavesNothing() = runBlocking {
        val backend = FakeSecretBackend()
        val store = LinuxDeviceStore(backend)
        val core = EnrollmentCore(store) { _ ->
            DeviceBlobFetcher { _, _ -> throw IOException("network down") }
        }
        core.begin("https://example.ts.net")
        val error = runCatching { core.complete("$deviceId.$fetchToken") }.exceptionOrNull()
        assertTrue("IOException が伝播する: $error", error is IOException)
        assertTrue(backend.items.isEmpty())
        assertNull(store.load())
    }

    @Test
    fun invalidCodeDoesNotFetchOrSave() {
        val backend = FakeSecretBackend()
        val store = LinuxDeviceStore(backend)
        var fetched = false
        val core = EnrollmentCore(store) { _ ->
            DeviceBlobFetcher { _, _ ->
                fetched = true
                DeviceBlob(label = "android", blobB64 = "")
            }
        }
        core.begin("https://example.ts.net")
        assertThrows(IllegalArgumentException::class.java) {
            runBlocking { core.complete("not a code") }
        }
        assertTrue(!fetched)
        assertTrue(backend.items.isEmpty())
    }
}

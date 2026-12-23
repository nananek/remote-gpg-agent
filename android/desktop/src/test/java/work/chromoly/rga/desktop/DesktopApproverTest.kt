package work.chromoly.rga.desktop

import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import work.chromoly.rga.crypto.B64
import work.chromoly.rga.crypto.DevicePayload
import work.chromoly.rga.crypto.StoredDevice
import work.chromoly.rga.crypto.StoredKey
import work.chromoly.rga.data.DeviceBlob
import work.chromoly.rga.data.PendingRequest
import work.chromoly.rga.data.PendingResponse
import work.chromoly.rga.desktop.store.FakeSecretBackend
import work.chromoly.rga.desktop.store.LinuxDeviceStore
import work.chromoly.rga.desktop.store.SecretBackend
import java.nio.file.Files

class DesktopApproverTest {

    private val json = Json { encodeDefaults = true; ignoreUnknownKeys = true }
    private val deviceId = "devicelongid123456"
    private val fetchToken = "f".repeat(40)
    private val deviceToken = "d".repeat(40)

    private fun device() = StoredDevice(
        deviceId = deviceId,
        token = deviceToken,
        keys = listOf(
            StoredKey(
                fingerprint = "A".repeat(40),
                label = "personal",
                secret = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nfake\n-----END PGP PRIVATE KEY BLOCK-----",
                revocation = "",
            ),
        ),
    )

    private fun tempConfig(url: String): java.nio.file.Path {
        val dir = Files.createTempDirectory("rga-desktop-approver")
        val path = dir.resolve("linux.json")
        LinuxConfig.save(LinuxConfig(serverUrl = url), path)
        return path
    }

    private fun url(server: MockWebServer): String = server.url("/").toString().trimEnd('/')

    private fun pendingJson(vararg requests: PendingRequest): String =
        json.encodeToString(
            PendingResponse.serializer(),
            PendingResponse(requests = requests.toList(), serverNow = "2026-01-01T00:00:00Z"),
        )

    private fun request(id: String = "req-1") = PendingRequest(
        id = id,
        purpose = "git-commit",
        description = "commit",
        clientName = "git",
        keyFingerprint = "A".repeat(40),
        mode = "digest",
        dataSize = 10,
        dataAvailable = true,
        dataPreviewB64 = B64.encode("hello\n".toByteArray()),
        digestB64 = B64.encode(ByteArray(32) { 1 }),
        sigMetaB64 = B64.encode(byteArrayOf(1, 2, 3)),
        expiresAt = "2099-01-01T00:00:00Z",
        createdAt = "2026-01-01T00:00:00Z",
    )

    private fun await(
        approver: DesktopApprover,
        predicate: (DesktopApprover.UiState) -> Boolean,
    ): DesktopApprover.UiState = runBlocking {
        withTimeout(5000) { approver.state.first(predicate) }
    }

    @Test
    fun enrollmentFetchesBlobFromMockServerWithLinuxClientHeader() {
        val server = MockWebServer()
        server.start()
        val backend = FakeSecretBackend()
        val store = LinuxDeviceStore(backend)
        var openedUrl: String? = null
        val approver = DesktopApprover(
            store = store,
            configPath = tempConfig(url(server)),
            browserOpener = { openedUrl = it },
            pollDelayMs = 60_000,
        )
        try {
            assertEquals(DesktopApprover.Phase.NeedsEnrollment, approver.state.value.phase)
            approver.beginEnrollment()
            val enrollUrl = openedUrl
            assertNotNull("ブラウザで開く URL が作られる", enrollUrl)
            assertTrue(enrollUrl!!.startsWith(url(server) + "/#device="))
            val spki = B64.urlDecode(enrollUrl.substringAfter("#device="))

            val payload = DevicePayload(
                v = 1,
                token = deviceToken,
                keys = device().keys,
            )
            val sealed = TestDeviceEnvelope.seal(
                spki,
                json.encodeToString(DevicePayload.serializer(), payload),
            )
            server.enqueue(
                MockResponse()
                    .setResponseCode(200)
                    .setBody(json.encodeToString(DeviceBlob.serializer(), DeviceBlob("android", sealed))),
            )
            server.enqueue(
                MockResponse().setResponseCode(200).setBody(pendingJson()),
            )

            runBlocking { approver.submitReturnCode("$deviceId.$fetchToken") }

            val recorded = server.takeRequest()
            assertEquals("GET", recorded.method)
            assertEquals("/api/v1/device/$deviceId/blob", recorded.path)
            assertEquals("linux", recorded.getHeader("x-rga-client"))
            assertEquals("Bearer $fetchToken", recorded.getHeader("authorization"))

            val state = await(approver) { it.phase == DesktopApprover.Phase.Unlocked && !it.loading }
            assertEquals(1, state.keyCount)
            assertEquals(1, state.keys.size)
            assertEquals("A".repeat(40), state.keys[0].fingerprint)
            val saved = store.load()
            assertNotNull(saved)
            assertEquals(deviceId, saved!!.deviceId)
            assertEquals(deviceToken, saved.token)
            assertEquals(device().keys, saved.keys)
        } finally {
            approver.close()
            server.shutdown()
        }
    }

    @Test
    fun http401ReturnsToEnrollmentAndClearsStore() {
        val server = MockWebServer()
        server.start()
        val backend = FakeSecretBackend()
        val store = LinuxDeviceStore(backend)
        store.save(device())
        val approver = DesktopApprover(
            store = store,
            configPath = tempConfig(url(server)),
            pollDelayMs = 60_000,
        )
        try {
            assertEquals(DesktopApprover.Phase.Locked, approver.state.value.phase)
            server.enqueue(
                MockResponse().setResponseCode(401).setBody("""{"error":"unauthorized"}"""),
            )
            approver.unlock()
            val state = await(approver) { it.phase == DesktopApprover.Phase.NeedsEnrollment }
            assertTrue(state.error.orEmpty().contains("取り消されました"))
            assertNull(store.load())
            assertFalse(store.hasEnrollment())
            val recorded = server.takeRequest()
            assertEquals("linux", recorded.getHeader("x-rga-client"))
        } finally {
            approver.close()
            server.shutdown()
        }
    }

    @Test
    fun refreshFailureSurfacesErrorWithoutWipingListOrUnenrolling() {
        val server = MockWebServer()
        server.start()
        val backend = FakeSecretBackend()
        val store = LinuxDeviceStore(backend)
        store.save(device())
        val approver = DesktopApprover(
            store = store,
            configPath = tempConfig(url(server)),
            pollDelayMs = 60_000,
        )
        try {
            val req = request()
            server.enqueue(MockResponse().setResponseCode(200).setBody(pendingJson(req)))
            approver.unlock()
            val loaded = await(approver) {
                it.phase == DesktopApprover.Phase.Unlocked && !it.loading && it.requests.isNotEmpty()
            }
            assertEquals(listOf(req), loaded.requests)

            server.enqueue(
                MockResponse().setResponseCode(500).setBody("""{"error":"server down"}"""),
            )
            runBlocking { approver.refreshNow() }
            val failed = approver.state.value
            assertEquals("server down", failed.error)
            assertEquals(listOf(req), failed.requests)
            assertEquals(DesktopApprover.Phase.Unlocked, failed.phase)
            assertEquals(1, failed.keyCount)
            assertTrue(store.hasEnrollment())
        } finally {
            approver.close()
            server.shutdown()
        }
    }

    @Test
    fun deleteEnrollmentFailureSurfacesExceptionAndDoesNotPretendSuccess() {
        val server = MockWebServer()
        server.start()
        val base = FakeSecretBackend()
        val delegateStore = LinuxDeviceStore(base)
        delegateStore.save(device())
        val backend = object : SecretBackend {
            override fun put(service: String, account: String, secret: String) =
                base.put(service, account, secret)

            override fun get(service: String, account: String): String? = base.get(service, account)

            override fun remove(service: String, account: String) {
                throw IllegalStateException("cannot delete: keyring locked")
            }
        }
        val store = LinuxDeviceStore(backend)
        val approver = DesktopApprover(
            store = store,
            configPath = tempConfig(url(server)),
            pollDelayMs = 60_000,
        )
        try {
            server.enqueue(MockResponse().setResponseCode(200).setBody(pendingJson()))
            approver.unlock()
            await(approver) { it.phase == DesktopApprover.Phase.Unlocked && !it.loading }

            approver.deleteEnrollment()
            val state = approver.state.value
            assertEquals("cannot delete: keyring locked", state.error)
            assertNull(state.notice)
            assertEquals(DesktopApprover.Phase.Unlocked, state.phase)
            assertEquals(1, state.keyCount)
            assertEquals(1, state.keys.size)
            assertTrue(store.hasEnrollment())
        } finally {
            approver.close()
            server.shutdown()
        }
    }
}

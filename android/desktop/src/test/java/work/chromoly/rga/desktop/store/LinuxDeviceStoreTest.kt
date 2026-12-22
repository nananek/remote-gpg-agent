package work.chromoly.rga.desktop.store

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import work.chromoly.rga.crypto.StoredDevice
import work.chromoly.rga.crypto.StoredKey

/** メモリ上のフェイク。Secret Service 実体が無い環境でも保管層の契約を確かめる。 */
class FakeSecretBackend : SecretBackend {
    val items = mutableMapOf<Pair<String, String>, String>()

    override fun put(service: String, account: String, secret: String) {
        items[service to account] = secret
    }

    override fun get(service: String, account: String): String? = items[service to account]

    override fun remove(service: String, account: String) {
        items.remove(service to account)
    }
}

class LinuxDeviceStoreTest {

    private fun device(id: String): StoredDevice =
        StoredDevice(
            deviceId = id,
            token = "device-token-1",
            keys = listOf(
                StoredKey(
                    fingerprint = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    label = "personal",
                    secret = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nfake\n-----END PGP PRIVATE KEY BLOCK-----",
                    revocation = "",
                ),
            ),
        )

    @Test
    fun saveAndLoadRoundTrips() {
        val store = LinuxDeviceStore(FakeSecretBackend())
        assertFalse(store.hasEnrollment())
        assertNull(store.load())
        store.save(device("dev-1"))
        assertTrue(store.hasEnrollment())
        assertEquals("dev-1", store.deviceId())
        assertEquals(device("dev-1"), store.load())
    }

    @Test
    fun saveOverwritesAndClearRemoves() {
        val backend = FakeSecretBackend()
        val store = LinuxDeviceStore(backend)
        store.save(device("dev-1"))
        store.save(device("dev-2"))
        assertEquals(1, backend.items.size)
        assertEquals("dev-2", store.deviceId())
        store.clear()
        assertFalse(store.hasEnrollment())
        assertNull(store.load())
    }

    @Test
    fun storedUnderTheDocumentedServiceAndAccount() {
        val backend = FakeSecretBackend()
        LinuxDeviceStore(backend).save(device("dev-1"))
        assertEquals(
            setOf(LinuxDeviceStore.SERVICE to LinuxDeviceStore.ACCOUNT),
            backend.items.keys,
        )
        assertEquals("work.chromoly.rga", LinuxDeviceStore.SERVICE)
        assertEquals("device-store/v1", LinuxDeviceStore.ACCOUNT)
    }
}

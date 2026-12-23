package work.chromoly.rga.desktop.store

import com.github.javakeyring.PasswordAccessException
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import work.chromoly.rga.crypto.StoredDevice

/** 常に例外を投げるフェイク。保管庫のアクセス失敗が「未登録」に化けないことを確かめる。 */
class ThrowingSecretBackend(private val failure: RuntimeException) : SecretBackend {
    override fun put(service: String, account: String, secret: String) = throw failure
    override fun get(service: String, account: String): String? = throw failure
    override fun remove(service: String, account: String) = throw failure
}

class SecretBackendTest {

    @Test
    fun backendFailurePropagatesFromLoadAndHasEnrollment() {
        val store = LinuxDeviceStore(ThrowingSecretBackend(IllegalStateException("locked")))
        assertThrows(IllegalStateException::class.java) { store.load() }
        assertThrows(IllegalStateException::class.java) { store.hasEnrollment() }
        assertThrows(IllegalStateException::class.java) { store.deviceId() }
    }

    @Test
    fun backendFailurePropagatesFromClear() {
        val store = LinuxDeviceStore(ThrowingSecretBackend(IllegalStateException("dbus down")))
        assertThrows(IllegalStateException::class.java) { store.clear() }
    }

    @Test
    fun backendFailurePropagatesFromSave() {
        val store = LinuxDeviceStore(ThrowingSecretBackend(IllegalStateException("locked")))
        assertThrows(IllegalStateException::class.java) {
            store.save(StoredDevice(deviceId = "dev-1", token = "t", keys = emptyList()))
        }
    }

    // --- java-keyring 1.0.4 の不在メッセージの分類（依存の実物の文言で固定する） ---

    @Test
    fun freedesktopAbsenceMessageIsAbsence() {
        val e = PasswordAccessException(
            "No stored credentials match work.chromoly.rga account: device-store/v1",
        )
        assertTrue(isAbsenceError(e))
    }

    @Test
    fun kwalletAbsenceMessagesAreAbsence() {
        assertTrue(isAbsenceError(PasswordAccessException("Password is not in wallet")))
        assertTrue(
            isAbsenceError(
                PasswordAccessException("Password cannot be deleted, it is not in wallet"),
            ),
        )
    }

    @Test
    fun duplicateAndOtherFailuresAreNotAbsence() {
        assertFalse(
            isAbsenceError(
                PasswordAccessException(
                    "Too many stored credentials match work.chromoly.rga account: device-store/v1",
                ),
            ),
        )
        assertFalse(isAbsenceError(PasswordAccessException("collection is locked")))
        assertFalse(isAbsenceError(PasswordAccessException(null as String?)))
    }
}

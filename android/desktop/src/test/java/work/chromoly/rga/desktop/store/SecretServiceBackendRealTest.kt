package work.chromoly.rga.desktop.store

import com.github.javakeyring.PasswordAccessException
import org.freedesktop.secret.simple.SimpleCollection as LowLevelCollection
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import java.util.UUID

/**
 * 実物の Secret Service（GNOME Keyring）に対するゲート確認。
 * 通常の JVM テストでは動かさず、keyring を用意した環境で
 * RGA_REAL_KEYRING=1 のときだけ実行する（それ以外は skipped）。
 */
class SecretServiceBackendRealTest {

    @Before
    fun requireRealKeyring() {
        assumeTrue(
            "RGA_REAL_KEYRING=1 のときだけ実 Secret Service で実行する",
            System.getenv("RGA_REAL_KEYRING") == "1",
        )
    }

    @Test
    fun realBackendRoundTripOverwriteAbsentDuplicatesAndLocked() {
        val backend = SecretServiceBackend()
        val service = "work.chromoly.rga.gate.${UUID.randomUUID()}"
        val account = "device-store/v1"

        // 不在: get は null、remove は成功。
        assertNull(backend.get(service, account))
        backend.remove(service, account)

        // 保存・取得・同一識別子への上書き。
        backend.put(service, account, "secret-1")
        assertEquals("secret-1", backend.get(service, account))
        backend.put(service, account, "secret-2")
        assertEquals("secret-2", backend.get(service, account))

        // 重複: 低レベル API（org.freedesktop.secret）で replace=false の
        // createItem を直接呼び、同じ service/account の項目を 2 件目作る。
        // java-keyring の公開 API では重複を列挙・全件削除できない。
        val normalized = LowLevelCollection()
        normalized.createItem(
            "rga-gate-duplicate",
            "duplicate-secret",
            mapOf("service" to service, "account" to account),
        )
        val duplicateError = runCatching { backend.get(service, account) }.exceptionOrNull()
        assertTrue(
            "重複は PasswordAccessException で検出される: $duplicateError",
            duplicateError is PasswordAccessException,
        )
        assertTrue(
            "重複メッセージが java-keyring の期待形式: ${duplicateError?.message}",
            duplicateError!!.message.orEmpty().startsWith("Too many stored credentials match"),
        )
        println("REAL_KEYRING_DUPLICATE_ERROR=${duplicateError.javaClass.name}: ${duplicateError.message}")

        // 削除: 重複していない別項目で不在化を確認する。
        val singleService = "work.chromoly.rga.gate.${UUID.randomUUID()}"
        backend.put(singleService, account, "secret-3")
        backend.remove(singleService, account)
        assertNull(backend.get(singleService, account))
        // 既に無い項目の削除も成功する。
        backend.remove(singleService, account)

        // ロック: login collection をロックしてから、保存済みの項目を取得すると
        // null を返さず例外が伝播する（「未登録」に化けない）。
        val lockedService = "work.chromoly.rga.gate.${UUID.randomUUID()}"
        backend.put(lockedService, account, "secret-locked")
        normalized.lock()
        assertTrue("login collection がロック状態になる", normalized.isLocked)
        val lockedError = runCatching { backend.get(lockedService, account) }.exceptionOrNull()
        assertNotNull("ロック中の get は null を返さず例外になる", lockedError)
        println("REAL_KEYRING_LOCKED_GET_ERROR=${lockedError!!::class.java.name}: ${lockedError.message}")
    }
}

package work.chromoly.rga.desktop.store

import com.github.javakeyring.Keyring
import com.github.javakeyring.PasswordAccessException

/**
 * 秘密を1件単位で保管庫へ出し入れする最小インターフェース。
 * 実装は Secret Service（java-keyring 経由）に限る。平文ファイルへの
 * フォールバックは作らない（テストはフェイク実装で受ける）。
 */
interface SecretBackend {
    fun put(service: String, account: String, secret: String)

    /** 無ければ null。保管庫へ接続できない場合は例外にする（無言で null にしない）。 */
    fun get(service: String, account: String): String?

    fun remove(service: String, account: String)
}

/**
 * java-keyring による Secret Service バックエンド。
 * Linux では de.swiesend:secret-service + dbus-java 経由で
 * org.freedesktop.secrets を叩く。D-Bus セッションや Secret Service
 * 実体が無い環境では Keyring 生成時に例外となり、そのまま伝える。
 */
class SecretServiceBackend : SecretBackend {
    private val keyring: Keyring by lazy { Keyring.create() }

    override fun put(service: String, account: String, secret: String) {
        keyring.setPassword(service, account, secret)
    }

    override fun get(service: String, account: String): String? =
        try {
            keyring.getPassword(service, account)
        } catch (e: PasswordAccessException) {
            null
        }

    override fun remove(service: String, account: String) {
        try {
            keyring.deletePassword(service, account)
        } catch (e: PasswordAccessException) {
            // 既に無いものは消えたものとして扱う。
        }
    }
}

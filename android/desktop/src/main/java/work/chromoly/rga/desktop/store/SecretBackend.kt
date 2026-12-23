package work.chromoly.rga.desktop.store

import com.github.javakeyring.Keyring
import com.github.javakeyring.PasswordAccessException

/**
 * 秘密を1件単位で保管庫へ出し入れする最小インターフェース。
 * 実装は Secret Service（java-keyring 経由）に限る。平文ファイルへの
 * フォールバックは作らない（テストはフェイク実装で受ける）。
 *
 * 契約: 「項目が無い」ことと「保管庫へアクセスできない」ことは分ける。
 * get の不在は null、remove の不在は正常終了。それ以外（ロック中、
 * D-Bus エラー、重複など）は例外として呼び出し側へ伝播させる。
 * 「未登録のはずが実はアクセス失敗だった」という化け方をさせない。
 */
interface SecretBackend {
    fun put(service: String, account: String, secret: String)

    /** 無ければ null。保管庫へ接続できない場合は例外にする（無言で null にしない）。 */
    fun get(service: String, account: String): String?

    /** 無ければ何もしない。削除に失敗した場合は例外にする。 */
    fun remove(service: String, account: String)
}

/**
 * java-keyring 1.0.4 が「項目が無い」ことをどう表すか（依存の実物で確認済み）。
 *
 * PasswordAccessException はメッセージと原因しか持たない素の例外で、
 * 不在専用の型やコードは無い。不在もアクセス失敗も同じ例外で返るため、
 * バックエンド実装ごとの不在メッセージで見分けるしかない。
 * - Freedesktop（Secret Service）: "No stored credentials match <service> account: <account>"
 * - KWallet: "Password is not in wallet"（取得）／
 *   "Password cannot be deleted, it is not in wallet"（削除）
 *
 * 逆に、重複は Freedesktop 実装が "Too many stored credentials match ..."
 * という別の PasswordAccessException で検出する。不在とは扱わず伝播させる
 * （黙ってどれか1件を返したり消したりしない）。
 */
internal fun isAbsenceError(e: PasswordAccessException): Boolean {
    val message = e.message ?: return false
    return message.startsWith("No stored credentials match") ||
        message.contains("is not in wallet")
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
            // 不在だけを null にする。それ以外（ロック中・D-Bus エラー・
            // 重複 "Too many stored credentials match"）は失敗として伝える。
            if (isAbsenceError(e)) null else throw e
        }

    override fun remove(service: String, account: String) {
        try {
            keyring.deletePassword(service, account)
        } catch (e: PasswordAccessException) {
            // 既に無いものは消えたものとして扱う。削除自体の失敗や重複は
            // 成功扱いにせず伝える（clear が失敗を握り潰さないため）。
            if (!isAbsenceError(e)) throw e
        }
    }
}

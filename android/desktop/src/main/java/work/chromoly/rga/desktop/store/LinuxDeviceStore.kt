package work.chromoly.rga.desktop.store

import kotlinx.serialization.json.Json
import work.chromoly.rga.crypto.StoredDevice

/**
 * Android版 DeviceStore の Linux 版。Android Keystore で包んで
 * SharedPreferences に置く代わりに、StoredDevice の JSON を
 * 1項目として Secret Service へ預ける。追加の自前暗号化はしない
 * （保管庫自体が秘密を守る。設計メモ「保管層の設計」参照）。
 *
 * 項目の識別は service / account で行う。設計メモの属性
 * （application=work.chromoly.rga、kind=device-store、version=1）は
 * この2値へ写す。java-keyring の公開APIでは任意属性を付けられないため。
 *
 * バックエンドの例外は握り潰さない。不在だけが load の null と clear の
 * 正常終了になり、アクセス失敗と重複（同一識別子に複数項目がある状態。
 * java-keyring の Freedesktop 実装が例外で検出する）は呼び出し側へ伝わる。
 * 重複を全件消す修復は java-keyring の公開APIではできない（項目を列挙・
 * 個別削除する手段が無い）。docs/linux.md の「未確認のこと」参照。
 */
class LinuxDeviceStore(private val backend: SecretBackend) {
    private val json = Json { ignoreUnknownKeys = true }

    fun hasEnrollment(): Boolean = backend.get(SERVICE, ACCOUNT) != null

    fun deviceId(): String? = load()?.deviceId

    fun load(): StoredDevice? =
        backend.get(SERVICE, ACCOUNT)?.let {
            json.decodeFromString(StoredDevice.serializer(), it)
        }

    fun save(device: StoredDevice) {
        backend.put(SERVICE, ACCOUNT, json.encodeToString(StoredDevice.serializer(), device))
    }

    fun clear() {
        backend.remove(SERVICE, ACCOUNT)
    }

    companion object {
        const val SERVICE = "work.chromoly.rga"
        const val ACCOUNT = "device-store/v1"
    }
}

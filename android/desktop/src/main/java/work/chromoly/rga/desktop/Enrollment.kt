package work.chromoly.rga.desktop

import kotlinx.serialization.json.Json
import work.chromoly.rga.crypto.B64
import work.chromoly.rga.crypto.DeviceEnvelope
import work.chromoly.rga.crypto.DevicePayload
import work.chromoly.rga.crypto.StoredDevice
import work.chromoly.rga.data.Api
import work.chromoly.rga.data.DeviceBlob
import work.chromoly.rga.desktop.store.LinuxDeviceStore
import java.security.KeyPair

data class DeviceReturnCode(val deviceId: String, val fetchToken: String)

private val DEVICE_ID = Regex("[A-Za-z0-9_-]{16,32}")
private val FETCH_TOKEN = Regex("[A-Za-z0-9_-]{32,64}")
private val DEVICE_TOKEN = Regex("[A-Za-z0-9_-]{32,64}")

/**
 * 貼り付けられた戻りコード `deviceId.fetchToken` を読む。
 * Android アプリの deep-link フラグメント解析と同じ形式・文字種・長さ。
 */
fun parseDeviceReturnCode(raw: String): DeviceReturnCode? {
    val text = raw.trim()
    val dot = text.indexOf('.')
    if (dot <= 0 || dot == text.length - 1) return null
    val id = text.substring(0, dot)
    val token = text.substring(dot + 1)
    if (!DEVICE_ID.matches(id) || !FETCH_TOKEN.matches(token)) return null
    return DeviceReturnCode(id, token)
}

fun interface DeviceBlobFetcher {
    suspend fun fetch(deviceId: String, fetchToken: String): DeviceBlob
}

/**
 * 端末登録の中核。一時 EC P-256 鍵と fetchToken はメモリだけに置き、
 * 復号して得た長期デバイストークンと鍵は LinuxDeviceStore へ保存する。
 */
class EnrollmentCore(
    private val store: LinuxDeviceStore,
    private val blobFetcherFor: (String) -> DeviceBlobFetcher = { base ->
        DeviceBlobFetcher { deviceId, fetchToken ->
            Api(base, clientName = "linux").apply { token = fetchToken }.deviceBlob(deviceId)
        }
    },
) {
    private val json = Json { ignoreUnknownKeys = true }

    private data class Pending(val serverUrl: String, val pair: KeyPair)

    // 一時鍵とサーバ URL だけを持つ。ディスクへは書かない。
    private var pending: Pending? = null

    /** 一時鍵を作り、ブラウザで開く `#device=<base64url(SPKI)>` URL を返す。 */
    fun begin(serverUrl: String): String {
        val base = serverUrl.trim().trimEnd('/')
        require(base.isNotEmpty()) { "サーバ URL がありません" }
        val pair = DeviceEnvelope.generateKeyPair()
        pending = Pending(base, pair)
        val spki = B64.urlEncode(DeviceEnvelope.publicKeySpki(pair))
        return "$base/#device=$spki"
    }

    fun cancel() {
        pending = null
    }

    /**
     * 戻りコードを受け取り、fetchToken でブロブを 1 回取得して復号・保存する。
     * 失敗時は例外をそのまま伝播させ、保存しない。
     */
    suspend fun complete(rawCode: String): StoredDevice {
        val code = parseDeviceReturnCode(rawCode)
            ?: throw IllegalArgumentException("登録の戻り値が不正です")
        val current = pending
            ?: throw IllegalStateException("登録用の鍵がありません。「端末を登録」からやり直してください")
        val blob = blobFetcherFor(current.serverUrl).fetch(code.deviceId, code.fetchToken)
        if (blob.blobB64.isEmpty()) throw IllegalStateException("受け渡し用のブロブが空でした")
        val plain = DeviceEnvelope.decrypt(blob.blobB64, current.pair.private)
        val payload = json.decodeFromString(DevicePayload.serializer(), plain)
        if (payload.keys.isEmpty()) throw IllegalStateException("鍵が入っていませんでした")
        if (!DEVICE_TOKEN.matches(payload.token)) {
            throw IllegalStateException("デバイストークンが入っていませんでした")
        }
        val device = StoredDevice(deviceId = code.deviceId, token = payload.token, keys = payload.keys)
        store.save(device)
        pending = null
        return device
    }
}

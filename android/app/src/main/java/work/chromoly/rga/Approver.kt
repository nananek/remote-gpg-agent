package work.chromoly.rga

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.serialization.json.Json
import work.chromoly.rga.crypto.B64
import work.chromoly.rga.crypto.DeviceEnvelope
import work.chromoly.rga.crypto.DevicePayload
import work.chromoly.rga.crypto.DeviceStore
import work.chromoly.rga.crypto.Pgp
import work.chromoly.rga.crypto.StoredDevice
import work.chromoly.rga.data.Api
import work.chromoly.rga.data.PendingRequest
import java.security.KeyPair
import javax.crypto.Cipher

/**
 * 承認クライアントの状態。
 *
 * 鍵は Keystore の鍵（生体認証つき）で包んで prefs に置き、解錠中だけメモリに
 * 平文で持つ。生体認証は Activity 側（BiometricPrompt）が Cipher を通すので、
 * ここは Cipher を受け取るだけにする。
 */
class Approver(app: Application) : AndroidViewModel(app) {

    enum class Phase { NeedsServer, NeedsEnrollment, Locked, Unlocked }

    data class OpenKey(val fingerprint: String, val label: String, val secret: String)

    data class UiState(
        val phase: Phase = Phase.NeedsServer,
        val serverUrl: String = "",
        val requests: List<PendingRequest> = emptyList(),
        val keys: List<OpenKey> = emptyList(),
        val busy: Boolean = false,
        val error: String? = null,
        val notice: String? = null,
        /** Activity に生体認証を頼む合図。 */
        val unlockRequested: Boolean = false,
        /** 生体認証が通ったらこれを包んで保存する。 */
        val sealPending: StoredDevice? = null,
    )

    private val prefs = app.getSharedPreferences("rga", Application.MODE_PRIVATE)
    private val store = DeviceStore(app)
    private val json = Json { ignoreUnknownKeys = true }

    private val savedUrl = prefs.getString(KEY_URL, "").orEmpty()
    private val _state = MutableStateFlow(
        UiState(
            serverUrl = savedUrl,
            phase = when {
                savedUrl.isEmpty() -> Phase.NeedsServer
                store.hasEnrollment() -> Phase.Locked
                else -> Phase.NeedsEnrollment
            },
        ),
    )
    val state: StateFlow<UiState> = _state.asStateFlow()

    private var api: Api? = null
    private var poller: Job? = null
    private var enrollPair: KeyPair? = null

    init {
        if (savedUrl.isNotEmpty()) api = Api(savedUrl)
    }

    fun setServerUrl(url: String) {
        val clean = url.trim().trimEnd('/')
        if (clean.isEmpty() || !clean.startsWith("https://")) {
            _state.value = _state.value.copy(error = "https:// で始まる URL を入れてください")
            return
        }
        prefs.edit().putString(KEY_URL, clean).apply()
        api = Api(clean)
        _state.value = _state.value.copy(
            serverUrl = clean,
            phase = if (store.hasEnrollment()) Phase.Locked else Phase.NeedsEnrollment,
            error = null,
            requests = emptyList(),
        )
    }

    fun editServer() {
        _state.value = _state.value.copy(phase = Phase.NeedsServer, error = null, notice = null)
    }

    fun cancelEdit() {
        if (_state.value.serverUrl.isNotEmpty()) {
            _state.value = _state.value.copy(
                phase = if (store.hasEnrollment()) Phase.Locked else Phase.NeedsEnrollment,
                error = null,
            )
        }
    }

    fun dismissError() {
        _state.value = _state.value.copy(error = null, notice = null)
    }

    /** Custom Tab で開く登録 URL。デバイス鍵はここで作る（使い捨て）。 */
    fun enrollUrl(): String? {
        val base = _state.value.serverUrl
        if (base.isEmpty()) return null
        val pair = DeviceEnvelope.generateKeyPair()
        enrollPair = pair
        val spki = B64.urlEncode(DeviceEnvelope.publicKeySpki(pair))
        return "$base/#device=$spki"
    }

    /** Custom Tab からの戻り。ブロブを取って復号し、保存を Activity に頼む。 */
    fun onDevicePaired(deviceId: String, token: String) {
        val pair = enrollPair ?: run {
            _state.value = _state.value.copy(
                error = "登録用の鍵がありません。「端末を登録」からやり直してください",
            )
            return
        }
        val base = _state.value.serverUrl
        if (base.isEmpty()) return
        viewModelScope.launch {
            _state.value = _state.value.copy(busy = true, error = null)
            try {
                val client = Api(base).apply { this.token = token }
                val blob = client.deviceBlob(deviceId)
                if (blob.blobB64.isEmpty()) throw IllegalStateException("受け渡し用のブロブが空でした")
                val plain = DeviceEnvelope.decrypt(blob.blobB64, pair.private)
                val payload = json.decodeFromString(DevicePayload.serializer(), plain)
                if (payload.keys.isEmpty()) throw IllegalStateException("鍵が入っていませんでした")
                enrollPair = null
                _state.value = _state.value.copy(
                    busy = false,
                    sealPending = StoredDevice(deviceId = deviceId, token = token, keys = payload.keys),
                )
            } catch (e: Exception) {
                _state.value = _state.value.copy(busy = false, error = e.message ?: e.javaClass.simpleName)
            }
        }
    }

    /** 生体認証が通った Cipher で包んで保存し、そのまま解錠状態にする。 */
    fun onSealed(cipher: Cipher) {
        val pending = _state.value.sealPending ?: return
        try {
            store.save(cipher, pending)
            enrollPair = null
            api = Api(_state.value.serverUrl).apply { token = pending.token }
            _state.value = _state.value.copy(
                phase = Phase.Unlocked,
                sealPending = null,
                keys = pending.keys.map { OpenKey(it.fingerprint, it.label, it.secret) },
                notice = "この端末を登録しました（鍵 ${pending.keys.size} 個）",
            )
            registerPushIfAny()
            startPolling()
        } catch (e: Exception) {
            _state.value = _state.value.copy(sealPending = null, error = store.describe(e))
        }
    }

    fun sealFailed(message: String) {
        _state.value = _state.value.copy(sealPending = null, error = message)
    }

    fun requestUnlock() {
        if (_state.value.busy) return
        _state.value = _state.value.copy(unlockRequested = true, error = null)
    }

    fun onUnlockCancelled() {
        _state.value = _state.value.copy(unlockRequested = false)
    }

    /** 生体認証が通った Cipher で保存済みの端末情報を開く。 */
    fun unlockWith(cipher: Cipher) {
        try {
            val device = store.open(cipher)
            api = Api(_state.value.serverUrl).apply { token = device.token }
            _state.value = _state.value.copy(
                phase = Phase.Unlocked,
                unlockRequested = false,
                keys = device.keys.map { OpenKey(it.fingerprint, it.label, it.secret) },
                error = null,
                notice = null,
            )
            registerPushIfAny()
            startPolling()
        } catch (e: Exception) {
            _state.value = _state.value.copy(unlockRequested = false, error = store.describe(e))
        }
    }

    fun unlockFailed(message: String) {
        _state.value = _state.value.copy(unlockRequested = false, error = message)
    }

    fun lock() {
        poller?.cancel()
        poller = null
        _state.value = _state.value.copy(
            phase = Phase.Locked,
            keys = emptyList(),
            requests = emptyList(),
            notice = null,
            unlockRequested = false,
        )
    }

    fun refresh() {
        val api = api ?: return
        viewModelScope.launch {
            runCatching { api.pending() }
                .onSuccess { res -> _state.value = _state.value.copy(requests = res.requests, error = null) }
                .onFailure { e ->
                    if (e is work.chromoly.rga.data.ApiException && e.code == 401) {
                        lock()
                        _state.value = _state.value.copy(error = "登録が取り消されています。端末を登録し直してください")
                    }
                }
        }
    }

    fun approve(request: PendingRequest) {
        val api = api ?: return
        if (_state.value.busy) return
        viewModelScope.launch {
            _state.value = _state.value.copy(busy = true, error = null)
            try {
                if (request.mode != "digest") {
                    throw IllegalStateException("この要求は data モードです（このアプリは未対応）")
                }
                val digest = B64.decode(request.digestB64)
                if (digest.size != 32) throw IllegalStateException("digest の長さが不正です")
                val key = _state.value.keys.firstOrNull {
                    it.fingerprint.equals(request.keyFingerprint, ignoreCase = true)
                } ?: throw IllegalStateException("この鍵は解錠されていません")
                val signature = Pgp.signDigest(Pgp.readSecret(key.secret), digest)
                api.sign(request.id, B64.encode(signature))
                _state.value = _state.value.copy(busy = false, notice = "署名しました")
                refresh()
            } catch (e: Exception) {
                _state.value = _state.value.copy(busy = false, error = e.message ?: e.javaClass.simpleName)
            }
        }
    }

    fun deny(request: PendingRequest) {
        val api = api ?: return
        viewModelScope.launch {
            runCatching { api.deny(request.id, "アプリで拒否") }
                .onSuccess {
                    _state.value = _state.value.copy(notice = "拒否しました")
                    refresh()
                }
                .onFailure { e -> _state.value = _state.value.copy(error = e.message) }
        }
    }

    private fun startPolling() {
        poller?.cancel()
        val api = api ?: return
        poller = viewModelScope.launch {
            while (isActive) {
                runCatching { api.pending() }
                    .onSuccess { res -> _state.value = _state.value.copy(requests = res.requests) }
                    .onFailure { e ->
                        if (e is work.chromoly.rga.data.ApiException && e.code == 401) {
                            lock()
                            return@launch
                        }
                    }
                delay(3000)
            }
        }
    }

    private fun registerPushIfAny() {
        val api = api ?: return
        val token = prefs.getString(KEY_FCM, null) ?: return
        viewModelScope.launch {
            runCatching { api.registerFcm(token, android.os.Build.MODEL ?: "android") }
        }
    }

    fun onNewFcmToken(token: String) {
        prefs.edit().putString(KEY_FCM, token).apply()
        if (_state.value.phase == Phase.Unlocked) registerPushIfAny()
    }

    companion object {
        const val KEY_URL = "server_url"
        const val KEY_FCM = "fcm_token"
    }
}

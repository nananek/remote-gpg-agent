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
import work.chromoly.rga.auth.Passkeys
import work.chromoly.rga.crypto.B64
import work.chromoly.rga.crypto.Pgp
import work.chromoly.rga.crypto.Vault
import work.chromoly.rga.data.Api
import work.chromoly.rga.data.Envelope
import work.chromoly.rga.data.PendingRequest
import work.chromoly.rga.data.UnsealedKey

/**
 * 解錠した鍵はメモリだけに置く。プロセスが死ねば消える（envelope はサーバ、
 * パスキーは認証器にあるので、また解錠すれば戻る）。
 */
class Approver(app: Application) : AndroidViewModel(app) {

    enum class Phase { NeedsServer, Locked, Unlocked }

    data class OpenKey(val keyId: String, val fingerprint: String, val label: String, val secret: String)

    data class UiState(
        val phase: Phase = Phase.NeedsServer,
        val serverUrl: String = "",
        val requests: List<PendingRequest> = emptyList(),
        val keys: List<OpenKey> = emptyList(),
        val busy: Boolean = false,
        val error: String? = null,
        val notice: String? = null,
        val pushRegistered: Boolean = false,
    )

    private val prefs = app.getSharedPreferences("rga", Application.MODE_PRIVATE)
    private val json = Json { ignoreUnknownKeys = true }

    private val _state = MutableStateFlow(UiState(serverUrl = prefs.getString(KEY_URL, "").orEmpty()))
    val state: StateFlow<UiState> = _state.asStateFlow()

    private var api: Api? = null
    private var poller: Job? = null

    init {
        val saved = _state.value.serverUrl
        if (saved.isNotEmpty()) {
            api = Api(saved)
            _state.value = _state.value.copy(phase = Phase.Locked)
        }
    }

    fun setServerUrl(url: String) {
        val clean = url.trim().trimEnd('/')
        if (clean.isEmpty() || !clean.startsWith("https://")) {
            _state.value = _state.value.copy(error = "https:// で始まる URL を入れてください")
            return
        }
        prefs.edit().putString(KEY_URL, clean).apply()
        api = Api(clean)
        _state.value = _state.value.copy(serverUrl = clean, phase = Phase.Locked, error = null, requests = emptyList())
    }

    fun dismissError() {
        _state.value = _state.value.copy(error = null, notice = null)
    }

    /** 保存済み URL が違うときの入口。入力欄に戻すだけで、値は消さない。 */
    fun editServer() {
        _state.value = _state.value.copy(phase = Phase.NeedsServer, error = null, notice = null)
    }

    /** URL の編集をやめる。保存済みがあるときだけ解錠画面へ戻る。 */
    fun cancelEdit() {
        if (_state.value.serverUrl.isNotEmpty()) {
            _state.value = _state.value.copy(phase = Phase.Locked, error = null)
        }
    }

    fun unlock() {
        val api = api ?: return
        if (_state.value.busy) return
        viewModelScope.launch {
            _state.value = _state.value.copy(busy = true, error = null, notice = null)
            try {
                val keys = Passkeys(getApplication(), api.base)
                val options = api.loginOptions()
                val assertion = keys.login(options.options)
                api.loginVerify(options.ceremonyId, assertion.responseJson)
                val vault = api.state()
                val wrapKeys = mutableMapOf<String, ByteArray>()
                val opened = vault.envelopes.mapNotNull { env ->
                    val key = runCatching {
                        Vault.deriveWrapKey(assertion.prfOutput, B64.decode(env.hkdfSaltB64))
                    }.getOrElse { return@mapNotNull null }
                    val meta = vault.keys.firstOrNull { it.keyId == env.keyId } ?: return@mapNotNull null
                    val plain = runCatching { Vault.open(env, key, meta.fingerprint) }.getOrNull() ?: return@mapNotNull null
                    val secret = runCatching { json.decodeFromString<UnsealedKey>(plain) }.getOrNull()
                        ?: return@mapNotNull null
                    wrapKeys[env.keyId] = key
                    OpenKey(env.keyId, meta.fingerprint, meta.label, secret.secret)
                }
                if (opened.isEmpty()) {
                    _state.value = _state.value.copy(
                        busy = false,
                        phase = Phase.Locked,
                        error = "このパスキーで開ける鍵がありません（別のパスキーで解錠してください）",
                    )
                    return@launch
                }
                _state.value = _state.value.copy(
                    phase = Phase.Unlocked,
                    keys = opened,
                    busy = false,
                    error = null,
                    notice = "解錠しました（鍵 ${opened.size} 個）",
                )
                registerPushIfAny(api)
                startPolling()
            } catch (e: Exception) {
                _state.value = _state.value.copy(busy = false, error = e.message ?: e::class.java.simpleName)
            }
        }
    }

    fun lock() {
        poller?.cancel()
        poller = null
        viewModelScope.launch { runCatching { api?.logout() } }
        _state.value = _state.value.copy(phase = Phase.Locked, keys = emptyList(), requests = emptyList(), notice = null)
    }

    fun refresh() {
        val api = api ?: return
        viewModelScope.launch {
            runCatching { api.pending() }
                .onSuccess { res ->
                    _state.value = _state.value.copy(requests = res.requests, error = null)
                }
                .onFailure { e ->
                    if (e is work.chromoly.rga.data.ApiException && e.code == 401) {
                        lock()
                        _state.value = _state.value.copy(error = "セッションが切れました。もう一度解錠してください")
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
                _state.value = _state.value.copy(busy = false, error = e.message ?: e::class.java.simpleName)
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

    private fun registerPushIfAny(api: Api) {
        val token = prefs.getString(KEY_FCM, null) ?: return
        viewModelScope.launch {
            runCatching { api.registerFcm(token, android.os.Build.MODEL ?: "android") }
                .onSuccess { _state.value = _state.value.copy(pushRegistered = true) }
        }
    }

    fun onNewFcmToken(token: String) {
        prefs.edit().putString(KEY_FCM, token).apply()
        val api = api ?: return
        if (_state.value.phase != Phase.Unlocked) return
        registerPushIfAny(api)
    }

    private val envelopeSalt = mutableMapOf<String, ByteArray>()

    /** パスキー追加用: いま解錠中の鍵を新しい credential 用に封印し直す（未使用）。 */
    fun sealFor(prfOutput: ByteArray, envelope: Envelope): ByteArray =
        Vault.deriveWrapKey(prfOutput, B64.decode(envelope.hkdfSaltB64))

    companion object {
        const val KEY_URL = "server_url"
        const val KEY_FCM = "fcm_token"
    }
}

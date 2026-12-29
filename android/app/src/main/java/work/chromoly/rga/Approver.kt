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
import work.chromoly.rga.data.StoredTokenKey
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

    data class PushState(
        val permissionGranted: Boolean = false,
        val token: String? = null,
        val registered: Boolean = false,
        val error: String? = null,
    )

    data class UiState(
        val phase: Phase = Phase.NeedsServer,
        val serverUrl: String = "",
        val requests: List<PendingRequest> = emptyList(),
        val loading: Boolean = false,
        val keyCount: Int = 0,
        val busy: Boolean = false,
        val error: String? = null,
        val notice: String? = null,
        /** 通知の状態（設定画面で表示する）。 */
        val push: PushState = PushState(),
        val settingsOpen: Boolean = false,
        /** Activity に生体認証を頼む合図。 */
        val unlockRequested: Boolean = false,
        /** 生体認証が通ったらこれを包んで保存する。 */
        val sealPending: StoredDevice? = null,
        /** 生体認証が通ったらこの要求に署名する。 */
        val signPending: PendingRequest? = null,
        /** 署名 API を呼んでいる要求。このカードだけを止める。 */
        val signingId: String? = null,
        /** OpenKeychain のセキュリティキーで登録した token 鍵（秘密ではない）。 */
        val tokenKeys: List<StoredTokenKey> = emptyList(),
        /** 鍵一覧画面を開いているか。 */
        val keysOpen: Boolean = false,
        /** Activity に token 鍵の登録を頼む合図。 */
        val tokenRegisterRequested: Boolean = false,
        /** Activity に token 鍵での署名を頼む合図。 */
        val tokenSignPending: PendingRequest? = null,
    )

    private val prefs = app.getSharedPreferences("rga", Application.MODE_PRIVATE)
    private val store = DeviceStore(app)
    private val tokenStore = TokenKeyStore(app)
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
            tokenKeys = tokenStore.list(),
        ),
    )
    val state: StateFlow<UiState> = _state.asStateFlow()

    private var api: Api? = null
    private var poller: Job? = null
    private var enrollPair: KeyPair? = null
    /** 解錠セッションごとの世代。古いポーリングの応答で状態を上書きしない。 */
    private var pollGeneration = 0
    /** この画面で署名・拒否済みの要求。遅れて返ったポーリング結果で戻さない。 */
    private val resolved = mutableSetOf<String>()

    init {
        // 前回のプロセス終了などで残った OpenKeychain 用の一時ファイルを掃除する。
        TokenCache.cleanupAll(app)
        if (savedUrl.isNotEmpty()) {
            Api.warmup(savedUrl)
            api = Api(savedUrl)
        }
    }

    /** 解錠後に走る最初の一覧取得が待たないよう、接続だけ先に温める。 */
    fun warmup() {
        if (_state.value.serverUrl.isNotEmpty()) Api.warmup(_state.value.serverUrl)
    }

    fun setServerUrl(url: String) {
        val clean = url.trim().trimEnd('/')
        if (clean.isEmpty() || !clean.startsWith("https://")) {
            _state.value = _state.value.copy(error = "https:// で始まる URL を入れてください")
            return
        }
        prefs.edit().putString(KEY_URL, clean).apply()
        Api.warmup(clean)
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

    /** Custom Tab からの戻り。fetchToken でブロブを取り、復号して保存を Activity に頼む。 */
    fun onDevicePaired(deviceId: String, fetchToken: String) {
        if (!deviceId.matches(Regex("[A-Za-z0-9_-]{16,32}")) ||
            !fetchToken.matches(Regex("[A-Za-z0-9_-]{32,64}"))
        ) {
            _state.value = _state.value.copy(error = "登録の戻り値が不正です")
            return
        }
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
                val client = Api(base).apply { this.token = fetchToken }
                val blob = client.deviceBlob(deviceId)
                if (blob.blobB64.isEmpty()) throw IllegalStateException("受け渡し用のブロブが空でした")
                val plain = DeviceEnvelope.decrypt(blob.blobB64, pair.private)
                val payload = json.decodeFromString(DevicePayload.serializer(), plain)
                if (payload.keys.isEmpty()) throw IllegalStateException("鍵が入っていませんでした")
                if (!payload.token.matches(Regex("[A-Za-z0-9_-]{32,64}"))) {
                    throw IllegalStateException("デバイストークンが入っていませんでした")
                }
                enrollPair = null
                _state.value = _state.value.copy(
                    busy = false,
                    sealPending = StoredDevice(deviceId = deviceId, token = payload.token, keys = payload.keys),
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
                keyCount = pending.keys.size,
                loading = true,
                notice = "この端末を登録しました（鍵 ${pending.keys.size} 個）",
            )
            refreshPush()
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
        // 生体認証のダイアログが出ている間に接続を温める。
        warmup()
        _state.value = _state.value.copy(unlockRequested = true, error = null)
    }

    fun onUnlockCancelled() {
        _state.value = _state.value.copy(unlockRequested = false)
    }

    /** 生体認証が通った Cipher で保存済みの端末情報を開く。鍵素材はメモリに残さない。 */
    fun unlockWith(cipher: Cipher) {
        try {
            val device = store.open(cipher)
            api = Api(_state.value.serverUrl).apply { token = device.token }
            _state.value = _state.value.copy(
                phase = Phase.Unlocked,
                unlockRequested = false,
                keyCount = device.keys.size,
                loading = true,
                error = null,
                notice = null,
            )
            refreshPush()
            startPolling()
        } catch (e: Exception) {
            handleOpenFailure(e)
        }
    }

    fun unlockFailed(message: String) {
        _state.value = _state.value.copy(unlockRequested = false, error = message)
    }

    fun lock() {
        pollGeneration++
        poller?.cancel()
        poller = null
        _state.value = _state.value.copy(
            // 未登録なら解錠画面ではなく登録画面に戻す（行き止まりにしない）。
            phase = if (store.hasEnrollment()) Phase.Locked else Phase.NeedsEnrollment,
            keyCount = 0,
            requests = emptyList(),
            loading = false,
            notice = null,
            unlockRequested = false,
            signPending = null,
            signingId = null,
            tokenSignPending = null,
            tokenRegisterRequested = false,
        )
    }

    /** 鍵が無効化された・blob が無い、は登録からやり直す。 */
    private fun handleOpenFailure(e: Exception) {
        val message = store.describe(e)
        if (e is android.security.keystore.KeyPermanentlyInvalidatedException || !store.hasEnrollment()) {
            store.clear()
            poller?.cancel()
            poller = null
            _state.value = _state.value.copy(
                phase = Phase.NeedsEnrollment,
                keyCount = 0,
                requests = emptyList(),
                loading = false,
                unlockRequested = false,
                signPending = null,
                signingId = null,
                tokenSignPending = null,
                error = message,
            )
            return
        }
        _state.value = _state.value.copy(
            unlockRequested = false,
            signPending = null,
            signingId = null,
            tokenSignPending = null,
            error = message,
        )
    }

    fun refresh() {
        val api = api ?: return
        val generation = pollGeneration
        _state.value = _state.value.copy(loading = true)
        viewModelScope.launch {
            runCatching { api.pending() }
                .onSuccess { res ->
                    if (generation == pollGeneration) {
                        _state.value = _state.value.copy(
                            requests = res.requests.filter { it.id !in resolved },
                            loading = false,
                            error = null,
                        )
                    }
                }
                .onFailure { e ->
                    if (generation == pollGeneration) {
                        _state.value = _state.value.copy(loading = false)
                        if (e is work.chromoly.rga.data.ApiException && e.code == 401) tokenRejected()
                    }
                }
        }
    }

    /** サーバがトークンを受け付けない = 登録が消えた。やり直しに戻す。 */
    private fun tokenRejected() {
        pollGeneration++
        poller?.cancel()
        poller = null
        store.clear()
        resolved.clear()
        _state.value = _state.value.copy(
            phase = Phase.NeedsEnrollment,
            keyCount = 0,
            requests = emptyList(),
            loading = false,
            signingId = null,
            error = "登録が取り消されました。端末を登録し直してください",
        )
    }

    /** 承認ボタン。digest は生体認証の後、data（token 鍵）は TokenSignActivity で署名する。 */
    fun requestSign(request: PendingRequest) {
        if (_state.value.busy || _state.value.signPending != null ||
            _state.value.signingId != null || _state.value.tokenSignPending != null
        ) return
        when (request.mode) {
            "digest" -> _state.value = _state.value.copy(signPending = request, error = null)
            "data" -> {
                val tokenKey = tokenStore.find(request.keyFingerprint)
                if (tokenKey == null) {
                    _state.value = _state.value.copy(
                        error = "この data モードの要求は、この端末に登録したセキュリティキー（token 鍵）と一致しません。署名しません。",
                    )
                    return
                }
                _state.value = _state.value.copy(tokenSignPending = request, error = null, notice = null)
            }
            else -> {
                _state.value = _state.value.copy(error = "未知の署名モードです（${request.mode}）")
            }
        }
    }

    fun signCancelled() {
        _state.value = _state.value.copy(signPending = null)
    }

    fun signFailed(message: String) {
        _state.value = _state.value.copy(signPending = null, error = message)
    }

    /** TokenRegisterActivity / TokenSignActivity に渡すサーバ URL と Bearer。 */
    fun tokenFlowCredentials(): Pair<String, String>? {
        val url = _state.value.serverUrl.takeIf { it.isNotEmpty() } ?: return null
        val bearer = api?.token?.takeIf { it.isNotEmpty() } ?: return null
        return url to bearer
    }

    fun openKeys() {
        _state.value = _state.value.copy(keysOpen = true, settingsOpen = false, error = null, notice = null)
    }

    fun closeKeys() {
        _state.value = _state.value.copy(keysOpen = false)
    }

    /** 鍵画面の「セキュリティキーを追加」。Activity 側で OpenKeychain の有無を確認して起動する。 */
    fun requestTokenRegistration() {
        if (_state.value.phase != Phase.Unlocked || _state.value.busy) return
        if (_state.value.tokenRegisterRequested) return
        if (tokenFlowCredentials() == null) {
            _state.value = _state.value.copy(error = "解錠してから、もう一度お試しください")
            return
        }
        _state.value = _state.value.copy(tokenRegisterRequested = true, error = null, notice = null)
    }

    fun onTokenRegisterLaunched() {
        _state.value = _state.value.copy(tokenRegisterRequested = false)
    }

    fun onTokenRegisterResult(ok: Boolean, message: String?) {
        _state.value = _state.value.copy(
            tokenRegisterRequested = false,
            tokenKeys = tokenStore.list(),
            notice = if (ok) "セキュリティキーを登録しました" else null,
            error = if (ok) null else (message ?: "セキュリティキーの登録に失敗しました"),
        )
    }

    fun onTokenSignLaunched(requestId: String) {
        _state.value = _state.value.copy(tokenSignPending = null, signingId = requestId)
    }

    fun onTokenSignResult(requestId: String, ok: Boolean, message: String?) {
        if (ok) {
            resolved += requestId
            _state.value = _state.value.copy(
                signingId = if (_state.value.signingId == requestId) null else _state.value.signingId,
                tokenSignPending = null,
                requests = _state.value.requests.filter { it.id != requestId },
                notice = "セキュリティキーで署名しました",
                error = null,
            )
        } else {
            _state.value = _state.value.copy(
                signingId = if (_state.value.signingId == requestId) null else _state.value.signingId,
                tokenSignPending = null,
                error = message ?: "セキュリティキーでの署名に失敗しました",
            )
        }
    }

    /** 生体認証が通った Cipher で鍵を開き、その場で署名して閉じる。 */
    fun signWith(cipher: Cipher, request: PendingRequest) {
        val api = api ?: return
        viewModelScope.launch {
            _state.value = _state.value.copy(signingId = request.id, signPending = null, error = null)
            try {
                val device = store.open(cipher)
                val digest = B64.decode(request.digestB64)
                if (digest.size != 32) throw IllegalStateException("digest の長さが不正です")
                // PWA と同じく、本体が同梱されている小さい要求は端末側で
                // OpenPGP digest を計算し直す。表示した内容と署名対象を一致させる。
                if (request.dataAvailable && request.dataSize <= SMALL_DATA_LIMIT) {
                    val meta = B64.decode(request.sigMetaB64)
                    val data = api.requestData(request.id)
                    if (data.size != request.dataSize) {
                        throw IllegalStateException("要求のデータ長が一致しません")
                    }
                    if (request.dataPreviewB64.isNotEmpty()) {
                        val preview = B64.decode(request.dataPreviewB64)
                        if (data.size < preview.size ||
                            !data.copyOfRange(0, preview.size).contentEquals(preview)
                        ) {
                            throw IllegalStateException("要求のプレビューが署名対象と一致しません")
                        }
                    }
                    if (!Pgp.signedDigest(data, meta).contentEquals(digest)) {
                        throw IllegalStateException("要求の digest が署名対象と一致しません")
                    }
                }
                val key = device.keys.firstOrNull {
                    it.fingerprint.equals(request.keyFingerprint, ignoreCase = true)
                } ?: throw IllegalStateException("この鍵は端末にありません")
                val signature = Pgp.signDigest(Pgp.readSecret(key.secret), digest)
                api.sign(request.id, B64.encode(signature))
                resolved += request.id
                _state.value = _state.value.copy(
                    signingId = null,
                    requests = _state.value.requests.filter { it.id != request.id },
                    notice = "署名しました",
                )
            } catch (e: Exception) {
                _state.value = _state.value.copy(signingId = null)
                handleOpenFailure(e)
            }
        }
    }

    fun deny(request: PendingRequest) {
        val api = api ?: return
        viewModelScope.launch {
            runCatching { api.deny(request.id, "アプリで拒否") }
                .onSuccess {
                    resolved += request.id
                    _state.value = _state.value.copy(
                        requests = _state.value.requests.filter { it.id != request.id },
                        notice = "拒否しました",
                    )
                }
                .onFailure { e -> _state.value = _state.value.copy(error = e.message) }
        }
    }

    private fun startPolling() {
        poller?.cancel()
        val api = api ?: return
        val generation = ++pollGeneration
        poller = viewModelScope.launch {
            _state.value = _state.value.copy(loading = true)
            while (isActive) {
                val result = runCatching { api.pending() }
                if (!isActive || generation != pollGeneration) return@launch
                result
                    .onSuccess { res ->
                        _state.value = _state.value.copy(
                            requests = res.requests.filter { it.id !in resolved },
                            loading = false,
                        )
                    }
                    .onFailure { e ->
                        _state.value = _state.value.copy(loading = false)
                        if (e is work.chromoly.rga.data.ApiException && e.code == 401) {
                            tokenRejected()
                            return@launch
                        }
                    }
                delay(3000)
            }
        }
    }

    private fun registerPushIfAny(token: String? = prefs.getString(KEY_FCM, null)) {
        val api = api ?: return
        if (token.isNullOrEmpty()) {
            _state.value = _state.value.copy(
                push = _state.value.push.copy(registered = false, error = "FCM トークンがまだありません"),
            )
            return
        }
        viewModelScope.launch {
            runCatching { api.registerFcm(token, android.os.Build.MODEL ?: "android") }
                .onSuccess {
                    _state.value = _state.value.copy(
                        push = _state.value.push.copy(token = token, registered = true, error = null),
                    )
                }
                .onFailure { e ->
                    _state.value = _state.value.copy(
                        push = _state.value.push.copy(registered = false, error = e.message),
                    )
                }
        }
    }

    /**
     * 通知の状態を調べる。onNewToken は初回起動では来ないことがあるので、
     * 取得をこちらから能動的に行う（来ないまま登録されない、を防ぐ）。
     */
    fun refreshPush() {
        val ctx = getApplication<Application>()
        val enabled = androidx.core.app.NotificationManagerCompat.from(ctx).areNotificationsEnabled()
        _state.value = _state.value.copy(push = _state.value.push.copy(permissionGranted = enabled))
        com.google.firebase.messaging.FirebaseMessaging.getInstance().token
            .addOnCompleteListener { task ->
                if (!task.isSuccessful) {
                    _state.value = _state.value.copy(
                        push = _state.value.push.copy(
                            registered = false,
                            error = task.exception?.message ?: "FCM トークンを取得できません",
                        ),
                    )
                    return@addOnCompleteListener
                }
                val token = task.result
                if (token.isNullOrEmpty()) return@addOnCompleteListener
                prefs.edit().putString(KEY_FCM, token).apply()
                registerPushIfAny(token)
            }
    }

    fun openSettings() {
        _state.value = _state.value.copy(settingsOpen = true, keysOpen = false)
        refreshPush()
    }

    fun closeSettings() {
        _state.value = _state.value.copy(settingsOpen = false)
    }

    /** 自分宛てにテスト通知を送る（FCM 登録と配信の疎通確認）。 */
    fun sendSelfTest() {
        val api = api ?: return
        _state.value = _state.value.copy(busy = true, error = null, notice = null)
        viewModelScope.launch {
            runCatching { api.selfTestPush() }
                .onSuccess { res ->
                    _state.value = _state.value.copy(
                        busy = false,
                        notice = if (res.sent > 0) {
                            "テスト通知を送りました（${res.sent}/${res.tokens} 件）"
                        } else {
                            "送信できませんでした（登録 ${res.tokens} 件）"
                        },
                    )
                }
                .onFailure { e ->
                    _state.value = _state.value.copy(busy = false, error = e.message)
                }
        }
    }

    fun onNewFcmToken(token: String) {
        prefs.edit().putString(KEY_FCM, token).apply()
        if (_state.value.phase == Phase.Unlocked) registerPushIfAny()
    }

    companion object {
        const val KEY_URL = "server_url"
        const val KEY_FCM = "fcm_token"

        /** PWA が本体と digest の対応を検証できるデータの上限（internal/client/digest.go）。 */
        const val SMALL_DATA_LIMIT = 1 shl 20
    }
}

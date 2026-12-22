package work.chromoly.rga.desktop

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import work.chromoly.rga.crypto.B64
import work.chromoly.rga.crypto.DeviceEnvelope
import work.chromoly.rga.crypto.Pgp
import work.chromoly.rga.crypto.StoredDevice
import work.chromoly.rga.data.Api
import work.chromoly.rga.data.ApiException
import work.chromoly.rga.data.DeviceBlob
import work.chromoly.rga.data.PendingRequest
import work.chromoly.rga.desktop.store.LinuxDeviceStore
import java.awt.Desktop
import java.net.URI
import java.nio.file.Path

/**
 * Linux デスクトップ版の承認クライアント状態。
 *
 * Android の Approver から Android 依存（ViewModel、生体認証、Custom Tabs、
 * FCM、deep link）を除いたもの。解錠は Secret Service（OS の login keyring）の
 * ロック解除に委ね、このアプリ独自のパスフレーズや生体認証は持たない。
 * 鍵は LinuxDeviceStore にだけ保管し、署名要求のたびに保管庫を読み直す。
 */
class DesktopApprover(
    private val store: LinuxDeviceStore,
    private val configPath: Path = LinuxConfig.defaultPath(),
    private val apiFactory: (String, String) -> Api = { base, client -> Api(base, clientName = client) },
    private val browserOpener: (String) -> Unit = ::openInDefaultBrowser,
    private val pollDelayMs: Long = 3000L,
    dispatcher: CoroutineDispatcher = Dispatchers.Default,
    enrollmentFetcherFor: ((String) -> DeviceBlobFetcher)? = null,
) {
    enum class Phase { NeedsServer, NeedsEnrollment, Locked, Unlocked }

    enum class Screen { Requests, Detail, Keys, Settings }

    data class KeyView(
        val fingerprint: String,
        val label: String,
        val userId: String,
        val publicKeyArmored: String,
    )

    data class UiState(
        val phase: Phase = Phase.NeedsServer,
        val serverUrl: String = "",
        val requests: List<PendingRequest> = emptyList(),
        val loading: Boolean = false,
        val keyCount: Int = 0,
        val keys: List<KeyView> = emptyList(),
        val busy: Boolean = false,
        val error: String? = null,
        val notice: String? = null,
        val screen: Screen = Screen.Requests,
        val selectedRequestId: String? = null,
        val enrollmentUrl: String? = null,
        val signingId: String? = null,
    )

    private val scope = CoroutineScope(SupervisorJob() + dispatcher)

    private val enrollment = EnrollmentCore(
        store = store,
        blobFetcherFor = enrollmentFetcherFor ?: { base ->
            DeviceBlobFetcher { deviceId, fetchToken ->
                apiFactory(base, "linux").apply { token = fetchToken }.deviceBlob(deviceId)
            }
        },
    )

    private val _state: MutableStateFlow<UiState>
    val state: StateFlow<UiState>

    private var api: Api? = null
    private var poller: Job? = null
    private var pollGeneration = 0
    private val resolved = mutableSetOf<String>()

    init {
        val loaded = runCatching { LinuxConfig.load(configPath) }
        val url = loaded.getOrNull()?.serverUrl.orEmpty()
        val loadError = loaded.exceptionOrNull()?.let(::describe)
        val phase: Phase
        var error = loadError
        if (url.isEmpty()) {
            phase = Phase.NeedsServer
        } else {
            val detected = detectEnrollment()
            phase = detected.first
            if (detected.second != null) error = detected.second
        }
        _state = MutableStateFlow(UiState(phase = phase, serverUrl = url, error = error))
        state = _state.asStateFlow()
    }

    /** 保管庫の有無を調べる。アクセス失敗は「未登録」にせず例外の文言を返す。 */
    private fun detectEnrollment(): Pair<Phase, String?> =
        try {
            if (store.hasEnrollment()) Phase.Locked to null else Phase.NeedsEnrollment to null
        } catch (e: Exception) {
            Phase.Locked to describe(e)
        }

    fun setServerUrl(url: String) {
        val clean = url.trim().trimEnd('/')
        if (clean.isEmpty() || !clean.startsWith("https://")) {
            _state.update { it.copy(error = "https:// で始まる URL を入れてください") }
            return
        }
        try {
            LinuxConfig.save(LinuxConfig(serverUrl = clean), configPath)
        } catch (e: Exception) {
            _state.update { it.copy(error = "設定を保存できませんでした: ${describe(e)}") }
            return
        }
        stopPolling()
        api = null
        resolved.clear()
        enrollment.cancel()
        val detected = detectEnrollment()
        _state.update {
            it.copy(
                serverUrl = clean,
                phase = detected.first,
                requests = emptyList(),
                loading = false,
                keyCount = 0,
                keys = emptyList(),
                busy = false,
                error = detected.second,
                notice = null,
                screen = Screen.Requests,
                selectedRequestId = null,
                enrollmentUrl = null,
                signingId = null,
            )
        }
    }

    fun editServer() {
        stopPolling()
        api = null
        enrollment.cancel()
        _state.update {
            it.copy(
                phase = Phase.NeedsServer,
                error = null,
                notice = null,
                enrollmentUrl = null,
            )
        }
    }

    fun cancelEdit() {
        if (_state.value.serverUrl.isEmpty()) return
        val detected = detectEnrollment()
        _state.update {
            it.copy(
                phase = detected.first,
                error = detected.second,
                requests = emptyList(),
                loading = false,
                keyCount = 0,
                keys = emptyList(),
                screen = Screen.Requests,
                selectedRequestId = null,
            )
        }
    }

    fun dismissError() {
        _state.update { it.copy(error = null, notice = null) }
    }

    fun showNotice(text: String) {
        _state.update { it.copy(notice = text, error = null) }
    }

    /** ブラウザで PWA の端末受け渡しを開く。一時鍵はここで作られメモリだけに置く。 */
    fun beginEnrollment() {
        val base = _state.value.serverUrl
        if (base.isEmpty()) return
        try {
            val url = enrollment.begin(base)
            _state.update { it.copy(enrollmentUrl = url, error = null, notice = null) }
            runCatching { browserOpener(url) }.onFailure { e ->
                _state.update { it.copy(error = "ブラウザを開けませんでした: ${describe(e)}") }
            }
        } catch (e: Exception) {
            _state.update { it.copy(error = describe(e)) }
        }
    }

    /** 貼り付けられた戻りコードでブロブを取得・復号し、保管庫へ保存して解錠状態にする。 */
    suspend fun submitReturnCode(raw: String) {
        _state.update { it.copy(busy = true, error = null, notice = null) }
        try {
            val device = enrollment.complete(raw)
            val keyViews = keyViews(device)
            api = apiFactory(_state.value.serverUrl, "linux").apply { token = device.token }
            resolved.clear()
            _state.update {
                it.copy(
                    phase = Phase.Unlocked,
                    busy = false,
                    keyCount = device.keys.size,
                    keys = keyViews,
                    loading = true,
                    error = null,
                    notice = "この端末を登録しました（鍵 ${device.keys.size} 個）",
                    screen = Screen.Requests,
                    selectedRequestId = null,
                    enrollmentUrl = null,
                    signingId = null,
                )
            }
            startPolling()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            _state.update { it.copy(busy = false, error = describe(e)) }
        }
    }

    /** Secret Service から保存済み端末を読む。ロック中の例外はそのまま画面に出す。 */
    fun unlock() {
        if (_state.value.busy) return
        val base = _state.value.serverUrl
        if (base.isEmpty()) {
            _state.update { it.copy(phase = Phase.NeedsServer) }
            return
        }
        _state.update { it.copy(busy = true, error = null, notice = null) }
        val device = try {
            store.load()
        } catch (e: Exception) {
            _state.update { it.copy(busy = false, error = describe(e)) }
            return
        }
        if (device == null) {
            _state.update {
                it.copy(
                    busy = false,
                    phase = Phase.NeedsEnrollment,
                    keyCount = 0,
                    keys = emptyList(),
                    requests = emptyList(),
                    loading = false,
                    error = null,
                    notice = "保存された端末登録がありません。端末を登録してください",
                )
            }
            return
        }
        api = apiFactory(base, "linux").apply { token = device.token }
        resolved.clear()
        _state.update {
            it.copy(
                phase = Phase.Unlocked,
                busy = false,
                keyCount = device.keys.size,
                keys = keyViews(device),
                loading = true,
                error = null,
                notice = null,
                screen = Screen.Requests,
                selectedRequestId = null,
                signingId = null,
            )
        }
        startPolling()
    }

    fun lock() {
        stopPolling()
        api = null
        resolved.clear()
        val detected = detectEnrollment()
        _state.update {
            it.copy(
                phase = detected.first,
                keyCount = 0,
                keys = emptyList(),
                requests = emptyList(),
                loading = false,
                notice = null,
                error = detected.second,
                screen = Screen.Requests,
                selectedRequestId = null,
                signingId = null,
            )
        }
    }

    private fun stopPolling() {
        pollGeneration++
        poller?.cancel()
        poller = null
    }

    private fun startPolling() {
        val api = api ?: return
        poller?.cancel()
        val generation = ++pollGeneration
        poller = scope.launch {
            _state.update { it.copy(loading = true) }
            while (isActive) {
                refreshOnce(generation)
                delay(pollDelayMs)
            }
        }
    }

    /** 一覧取得。失敗時はエラーだけを出し、既存の一覧と解錠状態を壊さない。 */
    private suspend fun refreshOnce(generation: Int) {
        val api = api ?: return
        try {
            val res = api.pending()
            if (generation == pollGeneration) {
                _state.update {
                    it.copy(
                        requests = res.requests.filter { r -> r.id !in resolved },
                        loading = false,
                        error = null,
                    )
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (generation != pollGeneration) return
            if (e is ApiException && e.code == 401) {
                tokenRejected()
            } else {
                _state.update { it.copy(loading = false, error = describe(e)) }
            }
        }
    }

    /** 手動更新やテストから 1 回だけ取得する。 */
    suspend fun refreshNow() {
        refreshOnce(pollGeneration)
    }

    fun refresh() {
        scope.launch { refreshOnce(pollGeneration) }
    }

    /** サーバがトークンを受け付けない = 登録が消えた。登録画面へ戻す。 */
    private fun tokenRejected() {
        stopPolling()
        api = null
        resolved.clear()
        val clearError = runCatching { store.clear() }.exceptionOrNull()
        val message = if (clearError != null) {
            "登録が取り消されました。端末を登録し直してください" +
                "（保管庫の削除に失敗: ${describe(clearError)}）"
        } else {
            "登録が取り消されました。端末を登録し直してください"
        }
        _state.update {
            it.copy(
                phase = Phase.NeedsEnrollment,
                keyCount = 0,
                keys = emptyList(),
                requests = emptyList(),
                loading = false,
                screen = Screen.Requests,
                selectedRequestId = null,
                signingId = null,
                error = message,
                notice = null,
            )
        }
    }

    /** 設定画面の登録削除。保管庫の削除に失敗したら成功扱いにせず例外を出す。 */
    fun deleteEnrollment() {
        try {
            store.clear()
        } catch (e: Exception) {
            _state.update { it.copy(error = describe(e), notice = null) }
            return
        }
        stopPolling()
        api = null
        resolved.clear()
        enrollment.cancel()
        _state.update {
            it.copy(
                phase = Phase.NeedsEnrollment,
                keyCount = 0,
                keys = emptyList(),
                requests = emptyList(),
                loading = false,
                screen = Screen.Requests,
                selectedRequestId = null,
                signingId = null,
                error = null,
                notice = "端末の登録を削除しました",
            )
        }
    }

    fun approve(request: PendingRequest) {
        if (request.mode != "digest") {
            _state.update { it.copy(error = "この要求は data モードです（このアプリは未対応）") }
            return
        }
        if (_state.value.busy || _state.value.signingId != null) return
        scope.launch { performSign(request) }
    }

    /** 署名要求のたびに保管庫を読み直し、その鍵で digest に署名する。 */
    internal suspend fun performSign(request: PendingRequest) {
        if (request.mode != "digest") {
            _state.update { it.copy(error = "この要求は data モードです（このアプリは未対応）") }
            return
        }
        val api = api ?: return
        _state.update { it.copy(signingId = request.id, error = null, notice = null) }
        val device = try {
            store.load()
        } catch (e: Exception) {
            _state.update { it.copy(signingId = null, error = describe(e)) }
            return
        }
        if (device == null) {
            stopPolling()
            this.api = null
            resolved.clear()
            _state.update {
                it.copy(
                    signingId = null,
                    phase = Phase.NeedsEnrollment,
                    keyCount = 0,
                    keys = emptyList(),
                    requests = emptyList(),
                    loading = false,
                    screen = Screen.Requests,
                    selectedRequestId = null,
                    error = "保存された鍵がありません。端末を登録してください",
                )
            }
            return
        }
        try {
            val digest = B64.decode(request.digestB64)
            if (digest.size != 32) throw IllegalStateException("digest の長さが不正です")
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
            _state.update {
                val wasSelected = it.selectedRequestId == request.id
                it.copy(
                    signingId = null,
                    requests = it.requests.filter { r -> r.id != request.id },
                    selectedRequestId = if (wasSelected) null else it.selectedRequestId,
                    screen = if (wasSelected) Screen.Requests else it.screen,
                    notice = "署名しました",
                    error = null,
                )
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            _state.update { it.copy(signingId = null, error = describe(e)) }
        }
    }

    fun deny(request: PendingRequest) {
        val api = api ?: return
        scope.launch {
            try {
                api.deny(request.id, "Linux アプリで拒否")
                resolved += request.id
                _state.update {
                    val wasSelected = it.selectedRequestId == request.id
                    it.copy(
                        requests = it.requests.filter { r -> r.id != request.id },
                        selectedRequestId = if (wasSelected) null else it.selectedRequestId,
                        screen = if (wasSelected) Screen.Requests else it.screen,
                        notice = "拒否しました",
                        error = null,
                    )
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                _state.update { it.copy(error = describe(e)) }
            }
        }
    }

    fun openDetail(id: String) {
        _state.update { it.copy(screen = Screen.Detail, selectedRequestId = id) }
    }

    fun openRequests() {
        _state.update { it.copy(screen = Screen.Requests, selectedRequestId = null) }
    }

    fun openKeys() {
        _state.update { it.copy(screen = Screen.Keys, selectedRequestId = null) }
    }

    fun openSettings() {
        _state.update { it.copy(screen = Screen.Settings, selectedRequestId = null) }
    }

    fun close() {
        stopPolling()
        scope.cancel()
    }

    private fun keyViews(device: StoredDevice): List<KeyView> =
        device.keys.map { key ->
            val parsed = runCatching { Pgp.readSecret(key.secret) }
            val uid = parsed.getOrNull()?.let { secret ->
                runCatching { Pgp.userId(secret) }.getOrNull()
            } ?: "(uid を取得できません)"
            val publicKey = runCatching { Pgp.armoredPublicKey(key.secret) }.getOrDefault("")
            KeyView(
                fingerprint = key.fingerprint,
                label = key.label,
                userId = uid,
                publicKeyArmored = publicKey,
            )
        }

    companion object {
        /** PWA と同じ、本文を取得して digest を検算するデータの上限（1 MiB）。 */
        const val SMALL_DATA_LIMIT = 1 shl 20

        fun describe(e: Throwable): String = e.message ?: e.javaClass.simpleName
    }
}

/** 既定のブラウザで URL を開く。xdg-open を優先し、だめなら java.awt.Desktop。 */
fun openInDefaultBrowser(url: String) {
    try {
        ProcessBuilder("xdg-open", url).start()
        return
    } catch (_: Exception) {
        // fall through
    }
    if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
        Desktop.getDesktop().browse(URI(url))
        return
    }
    throw IllegalStateException("ブラウザを開ける環境ではありません")
}

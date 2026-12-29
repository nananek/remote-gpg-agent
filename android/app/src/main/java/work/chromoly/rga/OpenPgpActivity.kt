package work.chromoly.rga

import android.app.PendingIntent
import android.content.Intent
import android.os.Bundle
import androidx.activity.result.IntentSenderRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import org.openintents.openpgp.IOpenPgpService2
import org.openintents.openpgp.OpenPgpError
import org.openintents.openpgp.util.OpenPgpApi
import org.openintents.openpgp.util.OpenPgpServiceConnection
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

object TokenFlowExtras {
    const val EXTRA_SERVER_URL = "server_url"
    const val EXTRA_TOKEN = "token"
    const val EXTRA_REQUEST_ID = "request_id"
    const val EXTRA_FINGERPRINT = "fingerprint"
    const val EXTRA_DATA_SIZE = "data_size"
    const val EXTRA_DATA_SHA256 = "data_sha256"
    const val EXTRA_ERROR = "error"
}

class OpenPgpCancelledException(message: String = "OpenKeychain の操作がキャンセルされました") : Exception(message)
class OpenPgpRemoteException(message: String) : Exception(message)

data class PgpOperation(
    val intent: Intent,
    val inputFile: File? = null,
    val collectOutput: Boolean = false,
)

data class PgpResult(
    val intent: Intent,
    val output: ByteArray? = null,
)

/**
 * OpenKeychain の OpenPgpServiceConnection / executeApi を扱う基底 Activity。
 * USER_INTERACTION_REQUIRED のたびに PendingIntent を StartIntentSenderForResult で開き、
 * 返った Intent と新しい入力ストリームで executeApi を再実行する。複数回続くことがある。
 *
 * 画面回転やプロセス再生成で復元された場合は、進行中の処理を自動再開せず安全側で中断する。
 */
abstract class OpenPgpActivity : FragmentActivity() {
    protected val workScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private var interactionContinuation: kotlinx.coroutines.CancellableContinuation<Intent?>? = null
    private var openPgpBound: OpenPgpServiceConnection? = null

    private val interactionLauncher = registerForActivityResult(
        ActivityResultContracts.StartIntentSenderForResult(),
    ) { result ->
        val continuation = interactionContinuation
        interactionContinuation = null
        if (continuation != null && continuation.isActive) {
            if (result.resultCode == RESULT_OK) {
                continuation.resume(result.data ?: Intent())
            } else {
                continuation.resume(null)
            }
        }
    }

    protected fun abortedByRecreation(savedInstanceState: Bundle?): Boolean =
        savedInstanceState?.getBoolean(KEY_IN_PROGRESS, false) == true

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(KEY_IN_PROGRESS, true)
    }

    override fun onDestroy() {
        interactionContinuation?.cancel()
        interactionContinuation = null
        workScope.cancel()
        unbindOpenPgp()
        super.onDestroy()
    }

    protected fun finishWithError(message: String, configure: Intent.() -> Unit = {}) {
        val data = Intent().putExtra(TokenFlowExtras.EXTRA_ERROR, message).apply(configure)
        setResult(RESULT_CANCELED, data)
        finish()
    }

    protected fun finishOk(configure: Intent.() -> Unit = {}) {
        val data = Intent().apply(configure)
        setResult(RESULT_OK, data)
        finish()
    }

    protected fun checkOpenKeychainOrFail(): Boolean {
        val status = OpenKeychainCompat.resolve(this)
        if (!status.ok) {
            finishWithError(status.message)
            return false
        }
        return true
    }

    /**
     * 1 回分の executeApi。入力は毎回 inputFile から開き直す。
     */
    private fun executeOnce(
        connection: OpenPgpServiceConnection,
        baseIntent: Intent,
        op: PgpOperation,
    ): Pair<Intent, ByteArray?> {
        val service = connection.service
            ?: throw OpenPgpRemoteException("OpenKeychain のサービスに接続できません")
        val api = OpenPgpApi(applicationContext, service)
        val intent = Intent(baseIntent)
        val output = if (op.collectOutput) ByteArrayOutputStream() else null
        val input = op.inputFile?.let { FileInputStream(it) }
        return try {
            val result = api.executeApi(intent, input, output)
            result to output?.toByteArray()
        } finally {
            runCatching { input?.close() }
        }
    }

    protected suspend fun performOpenPgp(op: PgpOperation): PgpResult {
        val connection = bindOpenPgp()
        try {
            var nextIntent = op.intent
            var attempts = 0
            while (true) {
                if (++attempts > MAX_INTERACTIONS) {
                    throw OpenPgpRemoteException("OpenKeychain の操作回数が上限を超えました")
                }
                val (resultIntent, output) = withContext(Dispatchers.IO) {
                    executeOnce(connection, nextIntent, op)
                }
                val code = resultIntent.getIntExtra(OpenPgpApi.RESULT_CODE, OpenPgpApi.RESULT_CODE_ERROR)
                when (code) {
                    OpenPgpApi.RESULT_CODE_SUCCESS -> return PgpResult(resultIntent, output)
                    OpenPgpApi.RESULT_CODE_USER_INTERACTION_REQUIRED -> {
                        val pending = resultIntent.parcelableExtra<android.app.PendingIntent>(OpenPgpApi.RESULT_INTENT)
                            ?: throw OpenPgpRemoteException("OpenKeychain の操作画面を開けません")
                        val returned = awaitInteraction(pending)
                            ?: throw OpenPgpCancelledException()
                        nextIntent = returned
                    }
                    OpenPgpApi.RESULT_CODE_ERROR -> {
                        val err = resultIntent.parcelableExtra<OpenPgpError>(OpenPgpApi.RESULT_ERROR)
                        val detail = err?.message?.takeIf { it.isNotBlank() }
                        throw OpenPgpRemoteException(
                            if (detail != null) "OpenKeychain: $detail" else "OpenKeychain がエラーを返しました",
                        )
                    }
                    else -> throw OpenPgpRemoteException("OpenKeychain の応答が不正です（$code）")
                }
            }
        } finally {
            unbindOpenPgp(connection)
        }
    }

    private suspend fun bindOpenPgp(): OpenPgpServiceConnection {
        unbindOpenPgp()
        return suspendCancellableCoroutine { cont ->
            var connection: OpenPgpServiceConnection? = null
            val listener = object : OpenPgpServiceConnection.OnBound {
                override fun onBound(service: IOpenPgpService2) {
                    val current = connection
                    if (current != null && cont.isActive) cont.resume(current)
                }

                override fun onError(e: Exception) {
                    connection?.let { conn ->
                        if (openPgpBound === conn) openPgpBound = null
                        runCatching { conn.unbindFromService() }
                    }
                    if (cont.isActive) cont.resumeWithException(
                        OpenPgpRemoteException("OpenKeychain に接続できません: ${e.message ?: e.javaClass.simpleName}"),
                    )
                }
            }
            val conn = OpenPgpServiceConnection(applicationContext, OpenKeychainVersion.PACKAGE, listener)
            connection = conn
            openPgpBound = conn
            cont.invokeOnCancellation { unbindOpenPgp(conn) }
            try {
                conn.bindToService()
            } catch (e: Exception) {
                if (openPgpBound === conn) openPgpBound = null
                if (cont.isActive) cont.resumeWithException(e)
            }
        }
    }

    private fun unbindOpenPgp(connection: OpenPgpServiceConnection? = null) {
        val target = connection ?: openPgpBound ?: return
        if (connection == null || openPgpBound === connection) openPgpBound = null
        runCatching { target.unbindFromService() }
    }

    private suspend fun awaitInteraction(pending: PendingIntent): Intent? {
        return suspendCancellableCoroutine { cont ->
            interactionContinuation?.cancel()
            interactionContinuation = cont
            cont.invokeOnCancellation {
                if (interactionContinuation === cont) interactionContinuation = null
            }
            try {
                interactionLauncher.launch(IntentSenderRequest.Builder(pending.intentSender).build())
            } catch (e: Exception) {
                if (interactionContinuation === cont) interactionContinuation = null
                if (cont.isActive) cont.resumeWithException(e)
            }
        }
    }

    @Suppress("DEPRECATION")
    private inline fun <reified T : android.os.Parcelable> Intent.parcelableExtra(name: String): T? =
        getParcelableExtra(name) as? T

    companion object {
        private const val KEY_IN_PROGRESS = "rga_flow_in_progress"
        private const val MAX_INTERACTIONS = 8
    }
}

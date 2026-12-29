package work.chromoly.rga

import android.content.Intent
import android.os.Bundle
import androidx.activity.compose.setContent
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import org.openintents.openpgp.util.OpenPgpApi
import work.chromoly.rga.crypto.keyIdFromFingerprint
import work.chromoly.rga.crypto.keyIdToLong
import work.chromoly.rga.crypto.parseArmoredSignature
import work.chromoly.rga.data.Api
import work.chromoly.rga.ui.RgaTheme
import work.chromoly.rga.ui.TokenProgressScreen
import java.io.File

/**
 * data モードの承認要求を、OpenKeychain のセキュリティキーで署名する画面。
 *
 * データを cacheDir へストリーミングしてサイズ・SHA-256 を検算し、そのファイルを
 * 毎回開き直して ACTION_DETACHED_SIGN を実行する。成功・失敗・キャンセルすべてで
 * 一時ファイルを削除する。
 */
class TokenSignActivity : OpenPgpActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (abortedByRecreation(savedInstanceState)) {
            TokenCache.cleanupAll(this)
            val id = intent.getStringExtra(TokenFlowExtras.EXTRA_REQUEST_ID).orEmpty()
            finishWithError("画面の回転または再起動で署名を中断しました。もう一度操作してください") {
                if (id.isNotEmpty()) putExtra(TokenFlowExtras.EXTRA_REQUEST_ID, id)
            }
            return
        }
        TokenCache.cleanupAll(this)
        setContent { RgaTheme { TokenProgressScreen("セキュリティキーで署名しています…") } }

        val serverUrl = intent.getStringExtra(TokenFlowExtras.EXTRA_SERVER_URL).orEmpty()
        val token = intent.getStringExtra(TokenFlowExtras.EXTRA_TOKEN).orEmpty()
        val requestId = intent.getStringExtra(TokenFlowExtras.EXTRA_REQUEST_ID).orEmpty()
        val fingerprint = intent.getStringExtra(TokenFlowExtras.EXTRA_FINGERPRINT).orEmpty()
        val expectedSize = intent.getIntExtra(TokenFlowExtras.EXTRA_DATA_SIZE, -1)
        val expectedSha256 = intent.getStringExtra(TokenFlowExtras.EXTRA_DATA_SHA256).orEmpty()
        if (serverUrl.isEmpty() || token.isEmpty() || requestId.isEmpty() || fingerprint.isEmpty()) {
            finishWithError("署名要求の情報が不足しています。もう一度要求から操作してください") {
                if (requestId.isNotEmpty()) putExtra(TokenFlowExtras.EXTRA_REQUEST_ID, requestId)
            }
            return
        }
        val status = OpenKeychainCompat.resolve(this)
        if (!status.ok) {
            finishWithError(status.message) {
                putExtra(TokenFlowExtras.EXTRA_REQUEST_ID, requestId)
            }
            return
        }
        workScope.launch {
            runSign(serverUrl, token, requestId, fingerprint, expectedSize, expectedSha256)
        }
    }

    private suspend fun runSign(
        serverUrl: String,
        token: String,
        requestId: String,
        fingerprint: String,
        expectedSize: Int,
        expectedSha256: String,
    ) {
        val dataFile: File = TokenCache.file(this, "data.bin")
        try {
            val stored = TokenKeyStore(this).find(fingerprint)
                ?: throw IllegalStateException("この要求の鍵は端末に token 鍵として登録されていません")
            val keyId = keyIdFromFingerprint(fingerprint)
            if (stored.keyId.isNotEmpty() && !stored.keyId.equals(keyId, ignoreCase = true)) {
                throw IllegalStateException("保存された token 鍵の keyId が一致しません")
            }
            val masterKeyId = keyIdToLong(keyId)

            val api = Api(serverUrl).apply { this.token = token }
            api.requestDataToFile(requestId, dataFile, expectedSize, expectedSha256)

            val signed = performOpenPgp(
                PgpOperation(
                    intent = Intent(OpenPgpApi.ACTION_DETACHED_SIGN).apply {
                        putExtra(OpenPgpApi.EXTRA_SIGN_KEY_ID, masterKeyId)
                        putExtra(OpenPgpApi.EXTRA_REQUEST_ASCII_ARMOR, true)
                    },
                    inputFile = dataFile,
                ),
            )
            val signature = signed.intent.getByteArrayExtra(OpenPgpApi.RESULT_DETACHED_SIGNATURE)
                ?: throw IllegalStateException("OpenKeychain から署名を取得できませんでした")
            val armored = String(signature, Charsets.UTF_8)
            try {
                parseArmoredSignature(armored)
            } catch (e: IllegalArgumentException) {
                throw IllegalStateException("OpenKeychain の署名が不正です: ${e.message}")
            }
            api.signArmored(requestId, armored)
            finishOk { putExtra(TokenFlowExtras.EXTRA_REQUEST_ID, requestId) }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            finishWithError(e.message ?: e.javaClass.simpleName) {
                putExtra(TokenFlowExtras.EXTRA_REQUEST_ID, requestId)
            }
        } finally {
            runCatching { dataFile.delete() }
        }
    }
}

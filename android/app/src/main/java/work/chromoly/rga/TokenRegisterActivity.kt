package work.chromoly.rga

import android.content.Intent
import android.os.Bundle
import androidx.activity.compose.setContent
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import org.openintents.openpgp.util.OpenPgpApi
import work.chromoly.rga.crypto.keyIdToLong
import work.chromoly.rga.crypto.parseArmoredSignature
import work.chromoly.rga.crypto.parsePublicKey
import work.chromoly.rga.crypto.rearmorPublicKey
import work.chromoly.rga.crypto.tokenKeyProofMessage
import work.chromoly.rga.data.Api
import work.chromoly.rga.data.StoredTokenKey
import work.chromoly.rga.ui.RgaTheme
import work.chromoly.rga.ui.TokenProgressScreen
import java.io.File
import java.util.Locale

/**
 * セキュリティキー（OpenPGP カード）を token 鍵として登録する画面。
 *
 * OpenKeychain の鍵選択 → API 許可 → 公開鍵取得 → カードで挑戦文へ署名 を
 * 1 つの Activity で順に行う。途中で画面回転・プロセス終了したら自動再開しない。
 */
class TokenRegisterActivity : OpenPgpActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (abortedByRecreation(savedInstanceState)) {
            TokenCache.cleanupAll(this)
            finishWithError("画面の回転または再起動で登録を中断しました。もう一度操作してください")
            return
        }
        TokenCache.cleanupAll(this)
        setContent { RgaTheme { TokenProgressScreen("セキュリティキーを登録しています…") } }

        val serverUrl = intent.getStringExtra(TokenFlowExtras.EXTRA_SERVER_URL).orEmpty()
        val token = intent.getStringExtra(TokenFlowExtras.EXTRA_TOKEN).orEmpty()
        if (serverUrl.isEmpty() || token.isEmpty()) {
            finishWithError("サーバ情報がありません。解錠してからやり直してください")
            return
        }
        if (!checkOpenKeychainOrFail()) return
        workScope.launch { runRegistration(serverUrl, token) }
    }

    private suspend fun runRegistration(serverUrl: String, token: String) {
        var proofFile: File? = null
        try {
            // a) 鍵選択 + API 許可（複数 interaction があり得る）
            val choose = performOpenPgp(PgpOperation(Intent(OpenPgpApi.ACTION_GET_SIGN_KEY_ID)))
            val masterKeyId = choose.intent.getLongExtra(OpenPgpApi.RESULT_SIGN_KEY_ID, 0L)
            if (masterKeyId == 0L) {
                throw IllegalStateException("OpenKeychain から鍵 ID を取得できませんでした")
            }

            // b) 選択した鍵（公開鍵、 armored）
            val getKey = performOpenPgp(
                PgpOperation(
                    intent = Intent(OpenPgpApi.ACTION_GET_KEY).apply {
                        putExtra(OpenPgpApi.EXTRA_KEY_ID, masterKeyId)
                        putExtra(OpenPgpApi.EXTRA_REQUEST_ASCII_ARMOR, true)
                    },
                    collectOutput = true,
                ),
            )
            val publicKeyArmored = getKey.output?.toString(Charsets.UTF_8).orEmpty()
            if (!publicKeyArmored.contains("BEGIN PGP PUBLIC KEY BLOCK")) {
                throw IllegalStateException("OpenKeychain から公開鍵を取得できませんでした")
            }

            // c) 1 鍵リング・署名可能なサブキー・masterKeyId 一致を検証し、
            //    サーバへは検証済みの公開鍵リングだけを再 armor 化した 1 ブロックを送る。
            val parsed = parsePublicKey(publicKeyArmored)
            if (keyIdToLong(parsed.keyId) != masterKeyId) {
                throw IllegalStateException("選択した鍵と取得した公開鍵が一致しません")
            }
            val canonicalPublicKeyArmored = rearmorPublicKey(publicKeyArmored)
            val label = parsed.primaryUserId.ifEmpty { parsed.fingerprint.takeLast(16) }

            // d) チャレンジ取得 → 正規化メッセージへ detached 署名 → 登録
            val api = Api(serverUrl).apply { this.token = token }
            val challenge = api.tokenKeyChallenge()
            val message = tokenKeyProofMessage(
                challengeId = challenge.challengeId,
                nonceB64 = challenge.nonceB64,
                fingerprint = parsed.fingerprint,
                keyId = parsed.keyId,
            )
            val file = TokenCache.file(this, "proof.bin")
            proofFile = file
            file.writeBytes(message)

            val sign = performOpenPgp(
                PgpOperation(
                    intent = Intent(OpenPgpApi.ACTION_DETACHED_SIGN).apply {
                        putExtra(OpenPgpApi.EXTRA_SIGN_KEY_ID, masterKeyId)
                        putExtra(OpenPgpApi.EXTRA_REQUEST_ASCII_ARMOR, true)
                    },
                    inputFile = file,
                ),
            )
            val signature = sign.intent.getByteArrayExtra(OpenPgpApi.RESULT_DETACHED_SIGNATURE)
                ?: throw IllegalStateException("OpenKeychain から署名を取得できませんでした")
            val proofArmored = String(signature, Charsets.UTF_8)
            try {
                parseArmoredSignature(proofArmored)
            } catch (e: IllegalArgumentException) {
                throw IllegalStateException("OpenKeychain の署名が不正です: ${e.message}")
            }

            val info = api.registerTokenKey(
                challengeId = challenge.challengeId,
                label = label,
                publicKeyArmored = canonicalPublicKeyArmored,
                proofArmored = proofArmored,
            )
            val returnedFpr = info.fingerprint.ifEmpty { parsed.fingerprint }.uppercase(Locale.ROOT)
            if (returnedFpr != parsed.fingerprint) {
                throw IllegalStateException("サーバが返した fingerprint が一致しません")
            }
            TokenKeyStore(this).add(
                StoredTokenKey(
                    fingerprint = parsed.fingerprint,
                    keyId = parsed.keyId,
                    label = label,
                ),
            )
            finishOk()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            finishWithError(e.message ?: e.javaClass.simpleName)
        } finally {
            runCatching { proofFile?.delete() }
        }
    }
}

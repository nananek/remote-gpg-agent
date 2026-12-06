package work.chromoly.rga

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.browser.customtabs.CustomTabsIntent
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import work.chromoly.rga.crypto.DeviceStore
import work.chromoly.rga.crypto.StoredDevice
import work.chromoly.rga.ui.RgaApp
import work.chromoly.rga.ui.RgaTheme
import javax.crypto.Cipher

class MainActivity : FragmentActivity() {
    private val vm: Approver by viewModels()
    private val store by lazy { DeviceStore(applicationContext) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Android 15 以降は edge-to-edge が強制される。insets は Compose 側で
        // safeDrawing として食うので、バーは透明にしてアイコンだけ暗くする。
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.light(Color.TRANSPARENT, Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.light(Color.TRANSPARENT, Color.TRANSPARENT),
        )
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            ActivityCompat.requestPermissions(this, arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        }
        setContent {
            RgaTheme {
                val state by vm.state.collectAsStateWithLifecycle()
                LaunchedEffect(state.unlockRequested) {
                    if (state.unlockRequested) promptDecrypt()
                }
                LaunchedEffect(state.sealPending) {
                    state.sealPending?.let { promptEncrypt(it) }
                }
                LaunchedEffect(state.signPending) {
                    state.signPending?.let { promptSign(it) }
                }
                RgaApp(vm, onEnroll = { startEnrollment() })
            }
        }
        handleIntent(intent)
    }

    override fun onStart() {
        super.onStart()
        // 通知から戻ってきたときも、解錠後の最初の取得が待たないよう温める。
        vm.warmup()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIntent(intent)
    }

    /** バックグラウンドに回ったら平文の鍵を捨てる（構成変更では捨てない）。 */
    override fun onStop() {
        super.onStop()
        if (!isChangingConfigurations) vm.lock()
    }

    /** Custom Tab から戻ってきた登録結果（work.chromoly.rga://paired#<id>.<fetchToken>）。 */
    private fun handleIntent(intent: Intent?) {
        val uri = intent?.data ?: return
        if (!"work.chromoly.rga".equals(uri.scheme, ignoreCase = true)) return
        // authority 形式（//paired）でも path 形式（/paired）でも受ける。
        val host = uri.host ?: uri.path?.trimStart('/')
        if (host != "paired") return
        intent.data = null // 二度処理しない
        val fragment = uri.fragment ?: return
        val dot = fragment.indexOf('.')
        if (dot <= 0 || dot == fragment.length - 1) return
        vm.onDevicePaired(fragment.substring(0, dot), fragment.substring(dot + 1))
    }

    private fun startEnrollment() {
        val url = vm.enrollUrl() ?: return
        val tabs = CustomTabsIntent.Builder()
            .setShowTitle(true)
            .setUrlBarHidingEnabled(true)
            .build()
        tabs.launchUrl(this, Uri.parse(url))
    }

    private fun promptInfo(title: String) = BiometricPrompt.PromptInfo.Builder()
        .setTitle(title)
        .setSubtitle("署名鍵は生体認証なしでは開けません")
        .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        .setNegativeButtonText("キャンセル")
        .build()

    private fun callback(
        onCipher: (Cipher) -> Unit,
        onError: (String) -> Unit,
    ) = object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
            val cipher = result.cryptoObject?.cipher
            if (cipher == null) onError("認証結果に Cipher がありませんでした") else onCipher(cipher)
        }

        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
            onError(errString.toString())
        }
    }

    private fun promptDecrypt() {
        val cipher = try {
            store.decryptCipher()
        } catch (e: Exception) {
            vm.unlockFailed(store.describe(e))
            return
        }
        BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            callback(onCipher = { vm.unlockWith(it) }, onError = { vm.unlockFailed(it) }),
        ).authenticate(promptInfo("解錠"), BiometricPrompt.CryptoObject(cipher))
    }

    private fun promptSign(request: work.chromoly.rga.data.PendingRequest) {
        val cipher = try {
            store.decryptCipher()
        } catch (e: Exception) {
            vm.signFailed(store.describe(e))
            return
        }
        BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            callback(onCipher = { vm.signWith(it, request) }, onError = { vm.signFailed(it) }),
        ).authenticate(promptInfo("署名を承認"), BiometricPrompt.CryptoObject(cipher))
    }

    private fun promptEncrypt(pending: StoredDevice) {
        val cipher = try {
            store.encryptCipher()
        } catch (e: Exception) {
            vm.sealFailed(store.describe(e))
            return
        }
        BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            callback(onCipher = { vm.onSealed(it) }, onError = { vm.sealFailed(it) }),
        ).authenticate(promptInfo("この端末に鍵を保存"), BiometricPrompt.CryptoObject(cipher))
    }
}

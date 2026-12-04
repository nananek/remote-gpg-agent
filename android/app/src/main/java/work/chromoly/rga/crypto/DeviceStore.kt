package work.chromoly.rga.crypto

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import kotlinx.serialization.json.Json
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * 端末の鍵素材を Android Keystore の AES-256-GCM 鍵で包んで持つ。
 *
 * 鍵は生体認証を要求する（使うたび）。指紋を追加すると無効になり、再登録が要る。
 * PIN へのフォールバックは用意しない。
 */
class DeviceStore(private val context: Context) {
    private val prefs = context.getSharedPreferences("rga", Context.MODE_PRIVATE)
    private val json = Json { ignoreUnknownKeys = true }

    fun hasEnrollment(): Boolean = prefs.getString(KEY_BLOB, null) != null

    fun deviceId(): String? = prefs.getString(KEY_DEVICE_ID, null)

    /** 生体認証に渡す復号 Cipher。鍵がまだ無い／無効なら例外。 */
    fun decryptCipher(): Cipher {
        val key = key()
        val iv = prefs.getString(KEY_IV, null) ?: error("保存された鍵がありません")
        return Cipher.getInstance(TRANSFORMATION).apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, android.util.Base64.decode(iv, android.util.Base64.NO_WRAP)))
        }
    }

    /** 認証済み Cipher で保存済みの端末情報を開く。 */
    fun open(cipher: Cipher): StoredDevice {
        val raw = prefs.getString(KEY_BLOB, null) ?: error("保存された鍵がありません")
        val pt = cipher.doFinal(android.util.Base64.decode(raw, android.util.Base64.NO_WRAP))
        return json.decodeFromString(String(pt, Charsets.UTF_8))
    }

    /** 新しく包むための暗号 Cipher（生体認証つき）。 */
    fun encryptCipher(): Cipher {
        val key = key()
        return Cipher.getInstance(TRANSFORMATION).apply {
            init(Cipher.ENCRYPT_MODE, key)
        }
    }

    /** 認証済み Cipher で包んで保存する。IV は Cipher が持つ。 */
    fun save(cipher: Cipher, device: StoredDevice) {
        val ct = cipher.doFinal(json.encodeToString(StoredDevice.serializer(), device).toByteArray(Charsets.UTF_8))
        prefs.edit()
            .putString(KEY_IV, android.util.Base64.encodeToString(cipher.iv, android.util.Base64.NO_WRAP))
            .putString(KEY_BLOB, android.util.Base64.encodeToString(ct, android.util.Base64.NO_WRAP))
            .putString(KEY_DEVICE_ID, device.deviceId)
            .apply()
    }

    fun clear() {
        prefs.edit().remove(KEY_BLOB).remove(KEY_IV).remove(KEY_DEVICE_ID).apply()
        runCatching { keystore().deleteEntry(ALIAS) }
    }

    /** 認証の失敗理由をユーザー向けの 1 行にする。 */
    fun describe(e: Throwable): String = when (e) {
        is KeyPermanentlyInvalidatedException ->
            "生体認証が変わったため鍵が無効になりました。端末をもう一度登録してください"
        else -> e.message ?: e.javaClass.simpleName
    }

    private fun keystore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    private fun key(): SecretKey {
        val ks = keystore()
        (ks.getEntry(ALIAS, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= 30) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }
        generator.init(builder.build())
        return generator.generateKey()
    }

    companion object {
        private const val KEYSTORE = "AndroidKeyStore"
        private const val ALIAS = "rga-store"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val KEY_BLOB = "device_blob"
        private const val KEY_IV = "device_iv"
        private const val KEY_DEVICE_ID = "device_id"
    }
}

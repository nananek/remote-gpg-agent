package work.chromoly.rga.crypto

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * PWA が包んだ「解錠中の鍵」を開ける。
 *
 * アプリが渡した EC P-256 の公開鍵（SPKI）に対して、PWA は使い捨ての鍵で
 * ECDH → HKDF-SHA256 → AES-256-GCM をかける。salt は 32 byte のゼロ固定、
 * info は "rga-device-wrap:v1"（web/src/device.ts と同じ値）。
 */
object DeviceEnvelope {
    private val INFO = "rga-device-wrap:v1".toByteArray(Charsets.UTF_8)
    private val SALT = ByteArray(32)
    private val json = Json { ignoreUnknownKeys = true }

    fun generateKeyPair(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()

    fun publicKeySpki(pair: KeyPair): ByteArray = pair.public.encoded

    fun decrypt(blobB64: String, privateKey: PrivateKey): String {
        val box = json.parseToJsonElement(String(B64.urlDecode(blobB64), Charsets.UTF_8)).jsonObject
        val ephSpki = B64.urlDecode(box.str("eph"))
        val iv = B64.urlDecode(box.str("iv"))
        val ct = B64.urlDecode(box.str("ct"))
        val eph = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(ephSpki))
        val agreement = KeyAgreement.getInstance("ECDH").apply {
            init(privateKey)
            doPhase(eph, true)
        }
        val key = Vault.hkdfSha256(agreement.generateSecret(), SALT, INFO)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        }
        return String(cipher.doFinal(ct), Charsets.UTF_8)
    }

    private fun JsonObject.str(name: String): String =
        (this[name] ?: error("blob に $name がありません")).jsonPrimitive.content
}

/** 端末に保存する中身。Keystore の鍵で包んでから prefs に置く。 */
@Serializable
data class StoredKey(
    val fingerprint: String,
    val label: String = "",
    val secret: String,
    val revocation: String = "",
)

@Serializable
data class StoredDevice(
    val deviceId: String,
    val token: String,
    val keys: List<StoredKey>,
)

/** PWA が包んだ平文（web/src/device.ts の payload と同じ形）。 */
@Serializable
data class DevicePayload(
    val v: Int = 1,
    /** 承認 API の長期トークン。URI には載せず、この封筒の中だけに入れる。 */
    val token: String = "",
    val keys: List<StoredKey> = emptyList(),
)

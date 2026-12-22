package work.chromoly.rga.desktop

import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import work.chromoly.rga.crypto.B64
import work.chromoly.rga.crypto.DeviceEnvelope
import work.chromoly.rga.crypto.Vault
import java.security.KeyFactory
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** テストから DeviceEnvelope.decrypt の対向（PWA 側の包み）を作る。 */
object TestDeviceEnvelope {
    private const val INFO = "rga-device-wrap:v1"

    fun seal(spki: ByteArray, payloadJson: String): String {
        val peer = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))
        val eph = DeviceEnvelope.generateKeyPair()
        val ephSpki = DeviceEnvelope.publicKeySpki(eph)
        val agreement = KeyAgreement.getInstance("ECDH").apply {
            init(eph.private)
            doPhase(peer, true)
        }
        val key = Vault.hkdfSha256(
            agreement.generateSecret(),
            ByteArray(32),
            INFO.toByteArray(Charsets.UTF_8),
        )
        val iv = ByteArray(12) { (it + 1).toByte() }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        }
        val ct = cipher.doFinal(payloadJson.toByteArray(Charsets.UTF_8))
        val box = buildJsonObject {
            put("v", 1)
            put("eph", B64.urlEncode(ephSpki))
            put("iv", B64.urlEncode(iv))
            put("ct", B64.urlEncode(ct))
        }
        return B64.urlEncode(box.toString().toByteArray(Charsets.UTF_8))
    }
}

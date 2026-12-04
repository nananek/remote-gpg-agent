package work.chromoly.rga.crypto

import work.chromoly.rga.data.Envelope
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * envelope の封印・解錠。PWA の web/src/vault.ts と同じ式で、
 * HKDF-SHA256(PRF, salt) → AES-256-GCM、AAD は鍵の fingerprint。
 */
object Vault {
    private const val INFO = "remote-gpg-agent:v1:vault-wrap"
    private const val KEY_BYTES = 32

    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int = KEY_BYTES): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(salt, "HmacSHA256"))
        val prk = mac.doFinal(ikm)
        mac.init(SecretKeySpec(prk, "HmacSHA256"))
        val out = ByteArray(length)
        var t = ByteArray(0)
        var pos = 0
        var counter = 1
        while (pos < length) {
            mac.update(t)
            mac.update(info)
            mac.update(counter.toByte())
            t = mac.doFinal()
            val n = minOf(t.size, length - pos)
            System.arraycopy(t, 0, out, pos, n)
            pos += n
            counter++
        }
        return out
    }

    fun deriveWrapKey(prfOutput: ByteArray, hkdfSalt: ByteArray): ByteArray =
        hkdfSha256(prfOutput, hkdfSalt, INFO.toByteArray(Charsets.UTF_8))

    fun open(env: Envelope, wrapKey: ByteArray, fingerprint: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            SecretKeySpec(wrapKey, "AES"),
            GCMParameterSpec(128, B64.decode(env.ivB64)),
        )
        cipher.updateAAD(fingerprint.toByteArray(Charsets.UTF_8))
        return String(cipher.doFinal(B64.decode(env.ciphertextB64)), Charsets.UTF_8)
    }

    fun seal(
        plaintext: String,
        wrapKey: ByteArray,
        fingerprint: String,
        hkdfSalt: ByteArray,
        iv: ByteArray,
    ): Envelope {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(wrapKey, "AES"), GCMParameterSpec(128, iv))
        cipher.updateAAD(fingerprint.toByteArray(Charsets.UTF_8))
        val ct = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        return Envelope(
            credentialId = "",
            keyId = "",
            hkdfSaltB64 = B64.encode(hkdfSalt),
            ivB64 = B64.encode(iv),
            ciphertextB64 = B64.encode(ct),
        )
    }
}

package work.chromoly.rga.crypto

import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.openpgp.PGPObjectFactory
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPSecretKey
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.PGPSecretKeyRingCollection
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.jcajce.JcePBESecretKeyDecryptorBuilder
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.security.Security

/**
 * 鍵の読み取りと digest 署名。v4 EdDSA（curve25519Legacy）だけを扱う。
 *
 * アプリが返すのは 32 byte digest への raw 64 byte 署名で、OpenPGP の
 * signature packet は要求側（rga client）が組む。だからここに packet の
 * 組み立ては要らない（docs/android.md）。
 */
object Pgp {
    init {
        if (Security.getProvider("BC") == null) Security.addProvider(BouncyCastleProvider())
    }

    fun readSecret(armored: String): PGPSecretKey {
        val factory = PGPObjectFactory(
            PGPUtil.getDecoderStream(armored.byteInputStream()),
            JcaKeyFingerprintCalculator(),
        )
        var obj = factory.nextObject()
        while (obj != null) {
            when (obj) {
                is PGPSecretKeyRingCollection -> return obj.keyRings.asSequence().first().firstSecretKey()
                is PGPSecretKeyRing -> return obj.firstSecretKey()
            }
            obj = factory.nextObject()
        }
        throw IllegalArgumentException("armored 秘密鍵が見つかりません")
    }

    private fun PGPSecretKeyRing.firstSecretKey(): PGPSecretKey =
        secretKeys.asSequence().firstOrNull() ?: throw IllegalArgumentException("秘密鍵が空です")

    fun fingerprint(secret: PGPSecretKey): String = B64.hex(secret.publicKey.fingerprint)

    fun userId(secret: PGPSecretKey): String =
        secret.publicKey.userIDs.asSequence().firstOrNull() ?: "(uid なし)"

    /** 秘密鍵から armored 公開鍵を取り出す（デスクトップの「公開鍵をコピー」用）。 */
    fun armoredPublicKey(armoredSecret: String): String {
        val out = ByteArrayOutputStream()
        ArmoredOutputStream(out).use { armor -> readSecret(armoredSecret).publicKey.encode(armor) }
        return String(out.toByteArray(), Charsets.UTF_8)
    }

    /** 秘密鍵 packet の seed（32 byte）。MPI は先頭の 0 が落ちているので左詰めする。 */
    fun seed(secret: PGPSecretKey): ByteArray {
        val privateKey = secret.extractPrivateKey(
            JcePBESecretKeyDecryptorBuilder().setProvider("BC").build(null),
        )
        val raw = privateKey.privateKeyDataPacket.encoded
        // MPInteger は 2 byte のビット長 + 値。値は 33 byte 以下（先頭の 0 は落ちる）。
        if (raw.size < 3) throw IllegalArgumentException("秘密鍵 packet が短すぎます")
        val bits = ((raw[0].toInt() and 0xff) shl 8) or (raw[1].toInt() and 0xff)
        val n = (bits + 7) / 8
        if (n > 32 || raw.size < 2 + n) throw IllegalArgumentException("Ed25519 以外の鍵には対応していません")
        return ByteArray(32).also { raw.copyInto(it, 32 - n, 2, 2 + n) }
    }

    /** 公開鍵 packet から ed25519 の Q（32 byte、0x40 prefix を除く）を取り出す。 */
    fun publicKeyBytes(key: PGPPublicKey): ByteArray {
        val encoded = key.encoded
        // encoded は packet ヘッダ（tag + length）を含む。body の先頭が version。
        val start = if (encoded.isNotEmpty() && encoded[0].toInt() == 4) 0 else 2
        var i = start
        require(encoded.size > i + 8 && encoded[i].toInt() == 4) { "v4 の公開鍵ではありません" }
        i += 5 // version + creation time
        require(encoded[i].toInt() and 0xff == 22) { "EdDSA ではありません" }
        i += 1
        val oidLen = encoded[i].toInt() and 0xff
        i += 1 + oidLen
        val bits = ((encoded[i].toInt() and 0xff) shl 8) or (encoded[i + 1].toInt() and 0xff)
        i += 2
        val n = (bits + 7) / 8
        val q = encoded.copyOfRange(i, i + n)
        require(q.size == 33 && q[0] == 0x40.toByte()) { "EdDSA の公開鍵ではありません" }
        return q.copyOfRange(1, 33)
    }

    /** digest（32 byte）に Ed25519 で署名し、raw 64 byte を返す。 */
    fun signDigest(secret: PGPSecretKey, digest: ByteArray): ByteArray {
        require(digest.size == 32) { "digest は 32 byte である必要があります" }
        val params = Ed25519PrivateKeyParameters(seed(secret), 0)
        val signer = Ed25519Signer()
        signer.init(true, params)
        signer.update(digest, 0, digest.size)
        return signer.generateSignature()
    }

    /**
     * OpenPGP v4 の署名対象 digest。`internal/client/digest.go` の SignedDigest と
     * `web/src/pgp.ts` の openpgpDigest と同じ式で、クライアントが送った digest を
     * 端末側で検算するために使う。
     */
    fun signedDigest(data: ByteArray, sigMeta: ByteArray): ByteArray {
        val h = MessageDigest.getInstance("SHA-256")
        h.update(data)
        h.update(sigMeta)
        h.update(byteArrayOf(4, 0xFF.toByte()))
        h.update(
            byteArrayOf(
                (sigMeta.size ushr 24).toByte(),
                (sigMeta.size ushr 16).toByte(),
                (sigMeta.size ushr 8).toByte(),
                sigMeta.size.toByte(),
            ),
        )
        return h.digest()
    }

    /** テスト用: raw 署名を公開鍵で検証する。 */
    fun verifyDigest(publicKey: ByteArray, digest: ByteArray, signature: ByteArray): Boolean {
        val signer = Ed25519Signer()
        signer.init(false, Ed25519PublicKeyParameters(publicKey, 0))
        signer.update(digest, 0, digest.size)
        return signer.verifySignature(signature)
    }
}

package work.chromoly.rga.crypto

import org.bouncycastle.openpgp.PGPObjectFactory
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureList
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator

private const val SIGNATURE_BEGIN = "-----BEGIN PGP SIGNATURE-----"
private const val SIGNATURE_END = "-----END PGP SIGNATURE-----"

/**
 * armored detached 署名を検証して署名 packet を返す。
 * 開始/終了行が正確に 1 組だけで、BouncyCastle が PGPSignatureList（1 件以上）として
 * 解析できることを必須にする。秘密鍵・公開鍵など別のブロックが混ざったものは拒否する。
 */
fun parseArmoredSignature(armored: String): List<PGPSignature> {
    val normalized = armored.trim('\n', '\r')
    require(normalized.isNotEmpty()) { "PGP 署名が空です" }
    val lines = normalized.lines()
    require(lines.first() == SIGNATURE_BEGIN && lines.last() == SIGNATURE_END) {
        "PGP 署名の armor ブロックが不正です"
    }
    require(lines.count { it == SIGNATURE_BEGIN } == 1 && lines.count { it == SIGNATURE_END } == 1) {
        "PGP 署名の armor ブロックが複数含まれています"
    }
    require(lines.none { it.startsWith("-----BEGIN PGP ") && it != SIGNATURE_BEGIN }) {
        "PGP 署名以外の armor ブロックが含まれています"
    }
    require(
        !normalized.uppercase().contains("PRIVATE KEY BLOCK") &&
            !normalized.uppercase().contains("SECRET KEY BLOCK"),
    ) { "秘密鍵ブロックは署名として受け付けません" }

    try {
        val factory = PGPObjectFactory(
            PGPUtil.getDecoderStream(normalized.byteInputStream()),
            JcaKeyFingerprintCalculator(),
        )
        val signatures = mutableListOf<PGPSignature>()
        var sawSignatureList = false
        var obj = factory.nextObject()
        while (obj != null) {
            when (obj) {
                is PGPSignatureList -> {
                    if (obj.isEmpty()) throw IllegalArgumentException("PGP 署名が空です")
                    sawSignatureList = true
                    obj.iterator().forEach { signatures += it }
                }
                else -> throw IllegalArgumentException("PGP 署名以外のパケットが含まれています")
            }
            obj = factory.nextObject()
        }
        if (!sawSignatureList || signatures.isEmpty()) {
            throw IllegalArgumentException("PGP 署名が含まれていません")
        }
        return signatures
    } catch (e: IllegalArgumentException) {
        throw e
    } catch (e: Exception) {
        throw IllegalArgumentException("PGP 署名を解析できません: ${e.message ?: e.javaClass.simpleName}", e)
    }
}

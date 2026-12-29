package work.chromoly.rga.crypto

import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.openpgp.PGPKeyFlags
import org.bouncycastle.openpgp.PGPObjectFactory
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPPublicKeyRingCollection
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.PGPSecretKeyRingCollection
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator
import java.io.ByteArrayOutputStream
import java.util.Locale

/**
 * OpenKeychain のセキュリティキー（OpenPGP カード）で使う token 鍵の正規化処理。
 * サーバ側（internal/protocol）と同じ式で、アプリとサーバの間で署名対象を一致させる。
 */
data class ParsedPublicKey(
    val fingerprint: String,
    val keyId: String,
    val primaryUserId: String,
)

private const val TOKEN_KEY_PROOF_V1 = "rga-token-key:v1"
private val HEX40 = Regex("[0-9A-F]{40}")
private val HEX16 = Regex("[0-9A-F]{16}")
private val ARMOR_BEGIN = Regex("-----BEGIN PGP ([A-Z0-9 ]+)-----")
private val ARMOR_END = Regex("-----END PGP ([A-Z0-9 ]+)-----")

/** token 鍵登録の所持証明で署名する、末尾改行なしの LF 区切り 5 行。 */
fun tokenKeyProofMessage(
    challengeId: String,
    nonceB64: String,
    fingerprint: String,
    keyId: String,
): ByteArray = listOf(
    TOKEN_KEY_PROOF_V1,
    challengeId,
    nonceB64,
    fingerprint.trim().uppercase(Locale.ROOT),
    keyId.trim().uppercase(Locale.ROOT),
).joinToString("\n").toByteArray(Charsets.UTF_8)

/** fingerprint（40 hex 大文字）の下位 64bit（16 hex 大文字）。 */
fun keyIdFromFingerprint(fingerprint: String): String {
    val clean = fingerprint.trim().uppercase(Locale.ROOT)
    require(HEX40.matches(clean)) { "fingerprint は 40 桁の hex である必要があります" }
    return clean.takeLast(16)
}

/** keyId（16 hex）を OpenPgpApi.EXTRA_SIGN_KEY_ID で渡す long にする。 */
fun keyIdToLong(keyId: String): Long {
    val clean = keyId.trim().uppercase(Locale.ROOT)
    require(HEX16.matches(clean)) { "keyId は 16 桁の hex である必要があります" }
    return java.lang.Long.parseUnsignedLong(clean, 16)
}

private data class ValidatedPublicKeyRing(
    val ring: PGPPublicKeyRing,
    val parsed: ParsedPublicKey,
)

/**
 * armored 公開鍵を 1 鍵リングとして読み、fingerprint / keyId / primary user id を返す。
 * 秘密鍵ブロックの混入、1 以外の鍵リング、失効・期限切れ・署名不可（CAN_SIGN がない）
 * しかない鍵リングは拒否する。
 */
fun parsePublicKey(armored: String): ParsedPublicKey =
    parseAndValidatePublicKey(armored).parsed

/**
 * 検証済みの公開鍵リングだけを BouncyCastle で再 armor 化した 1 ブロックを返す。
 * 元の入力に余分なブロックが混ざっていても、サーバへ送る文字列には含まれない。
 */
fun rearmorPublicKey(armored: String): String {
    val ring = parseAndValidatePublicKey(armored).ring
    val out = ByteArrayOutputStream()
    ArmoredOutputStream(out).use { armor -> ring.encode(armor) }
    return out.toString(Charsets.UTF_8.name())
}

private fun parseAndValidatePublicKey(armored: String): ValidatedPublicKeyRing {
    requirePublicKeyArmorOnly(armored)
    val factory = PGPObjectFactory(
        PGPUtil.getDecoderStream(armored.byteInputStream()),
        JcaKeyFingerprintCalculator(),
    )
    val rings = mutableListOf<PGPPublicKeyRing>()
    var obj = factory.nextObject()
    while (obj != null) {
        when (obj) {
            is PGPSecretKeyRing, is PGPSecretKeyRingCollection ->
                throw IllegalArgumentException("秘密鍵ブロックは受け付けません")
            is PGPPublicKeyRingCollection -> rings += obj.keyRings.asSequence().toList()
            is PGPPublicKeyRing -> rings += obj
        }
        obj = factory.nextObject()
    }
    if (rings.size != 1) {
        throw IllegalArgumentException("公開鍵は 1 鍵リングである必要があります（${rings.size} 個）")
    }
    val ring = rings[0]
    val master = ring.publicKey ?: throw IllegalArgumentException("主鍵がありません")
    val fingerprint = B64.hex(master.fingerprint).uppercase(Locale.ROOT)
    val keyId = keyIdFromFingerprint(fingerprint)
    val userId = primaryUserId(master)
    if (master.hasRevocation()) throw IllegalArgumentException("鍵は失効しています")
    val now = System.currentTimeMillis()
    val signable = ring.publicKeys.asSequence().any { isSignable(it, master, now) }
    if (!signable) {
        throw IllegalArgumentException("署名可能な鍵（失効・期限切れでない）がありません")
    }
    return ValidatedPublicKeyRing(
        ring = ring,
        parsed = ParsedPublicKey(fingerprint = fingerprint, keyId = keyId, primaryUserId = userId),
    )
}

private fun requirePublicKeyArmorOnly(armored: String) {
    if (armored.contains("PRIVATE KEY BLOCK") || armored.contains("SECRET KEY BLOCK")) {
        throw IllegalArgumentException("秘密鍵ブロックは受け付けません")
    }
    val begins = ARMOR_BEGIN.findAll(armored).map { it.groupValues[1] }.toList()
    val ends = ARMOR_END.findAll(armored).map { it.groupValues[1] }.toList()
    if (begins != listOf("PUBLIC KEY BLOCK") || ends != listOf("PUBLIC KEY BLOCK")) {
        throw IllegalArgumentException("armored 公開鍵は PUBLIC KEY BLOCK 1 個だけである必要があります")
    }
}

private fun primaryUserId(master: PGPPublicKey): String {
    val ids = master.userIDs.asSequence().toList()
    if (ids.isEmpty()) return ""
    for (uid in ids) {
        val sigs = master.getSignaturesForID(uid)?.asSequence()?.toList().orEmpty()
        val self = sigs
            .filter { it.keyID == master.keyID && it.signatureType in CERTIFICATION_TYPES }
            .maxByOrNull { it.creationTime.time }
        if (self?.hashedSubPackets?.isPrimaryUserID == true) return uid
    }
    return ids.first()
}

private val CERTIFICATION_TYPES = setOf(0x10, 0x11, 0x12, 0x13)

private fun isSignable(key: PGPPublicKey, master: PGPPublicKey, now: Long): Boolean {
    if (key.hasRevocation()) return false
    val validSeconds = key.validSeconds
    if (validSeconds > 0) {
        val expiresAt = key.creationTime.time + validSeconds * 1000L
        if (expiresAt <= now) return false
    }
    val types = if (key.isMasterKey) {
        CERTIFICATION_TYPES + PGPSignature.DIRECT_KEY
    } else {
        setOf(PGPSignature.SUBKEY_BINDING)
    }
    val self = key.signatures.asSequence()
        .filter { it.keyID == master.keyID && it.signatureType in types }
        .maxByOrNull { it.creationTime.time }
        ?: return key.isMasterKey
    val flags = self.hashedSubPackets?.keyFlags ?: 0
    if (key.isMasterKey) {
        // key flags が無い古い鍵は主鍵で署名できる扱いにする。
        return flags == 0 || (flags and PGPKeyFlags.CAN_SIGN) != 0
    }
    return (flags and PGPKeyFlags.CAN_SIGN) != 0
}

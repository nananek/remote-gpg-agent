package work.chromoly.rga

import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyPacket
import org.bouncycastle.bcpg.sig.RevocationReasonTags
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.openpgp.PGPKeyFlags
import org.bouncycastle.openpgp.PGPKeyPair
import org.bouncycastle.openpgp.PGPKeyRingGenerator
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureGenerator
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPDigestCalculatorProviderBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyPair
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import work.chromoly.rga.crypto.ParsedPublicKey
import work.chromoly.rga.crypto.keyIdFromFingerprint
import work.chromoly.rga.crypto.keyIdToLong
import work.chromoly.rga.crypto.parseArmoredSignature
import work.chromoly.rga.crypto.parsePublicKey
import work.chromoly.rga.crypto.rearmorPublicKey
import work.chromoly.rga.crypto.tokenKeyProofMessage
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.KeyPairGenerator
import java.security.Security
import java.util.Date

class TokenKeyTest {

    private data class GeneratedKey(
        val keyPair: PGPKeyPair,
        val secretRing: PGPSecretKeyRing,
        val publicRing: PGPPublicKeyRing,
    )

    private fun ensureProvider() {
        if (Security.getProvider("BC") == null) Security.addProvider(BouncyCastleProvider())
    }

    private fun publicKeyFixture(): String =
        javaClass.classLoader!!.getResourceAsStream("openpgpjs-public.asc")!!
            .readBytes().toString(Charsets.UTF_8)

    private fun signatureFixture(): String =
        javaClass.classLoader!!.getResourceAsStream("openpgpjs-signature.asc")!!
            .readBytes().toString(Charsets.UTF_8)

    private fun generateKey(
        creation: Date = Date(),
        keyFlags: Int = PGPKeyFlags.CAN_CERTIFY or PGPKeyFlags.CAN_SIGN,
        expireSeconds: Long? = null,
        subkeyFlags: Int? = null,
    ): GeneratedKey {
        ensureProvider()
        val rsa = KeyPairGenerator.getInstance("RSA").apply { initialize(1024) }.generateKeyPair()
        val pair = JcaPGPKeyPair(
            PublicKeyPacket.VERSION_4,
            PublicKeyAlgorithmTags.RSA_GENERAL,
            rsa,
            creation,
        )
        val hashed = PGPSignatureSubpacketGenerator().apply {
            setSignatureCreationTime(false, creation)
            setKeyFlags(true, keyFlags)
            if (expireSeconds != null) setKeyExpirationTime(true, expireSeconds)
            setPrimaryUserID(true, true)
        }.generate()
        val checksum = JcaPGPDigestCalculatorProviderBuilder().setProvider("BC").build()
            .get(HashAlgorithmTags.SHA1)
        val signer = JcaPGPContentSignerBuilder(
            PublicKeyAlgorithmTags.RSA_GENERAL,
            HashAlgorithmTags.SHA256,
        ).setProvider("BC")
        val gen = PGPKeyRingGenerator(
            PGPSignature.POSITIVE_CERTIFICATION,
            pair,
            "Test User <test@example.com>",
            checksum,
            hashed,
            null,
            signer,
            null,
        )
        if (subkeyFlags != null) {
            val rsaSub = KeyPairGenerator.getInstance("RSA").apply { initialize(1024) }.generateKeyPair()
            val subPair = JcaPGPKeyPair(
                PublicKeyPacket.VERSION_4,
                PublicKeyAlgorithmTags.RSA_GENERAL,
                rsaSub,
                creation,
            )
            val subHashed = PGPSignatureSubpacketGenerator().apply {
                setSignatureCreationTime(false, creation)
                setKeyFlags(true, subkeyFlags)
                if (expireSeconds != null) setKeyExpirationTime(true, expireSeconds)
            }.generate()
            gen.addSubKey(subPair, subHashed, null)
        }
        return GeneratedKey(pair, gen.generateSecretKeyRing(), gen.generatePublicKeyRing())
    }

    private fun armor(ring: PGPPublicKeyRing): String {
        val out = ByteArrayOutputStream()
        ArmoredOutputStream(out).use { ring.encode(it) }
        return out.toString(Charsets.UTF_8.name())
    }

    private fun armorSecret(ring: PGPSecretKeyRing): String {
        val out = ByteArrayOutputStream()
        ArmoredOutputStream(out).use { ring.encode(it) }
        return out.toString(Charsets.UTF_8.name())
    }

    private fun revokedArmored(key: GeneratedKey): String {
        val master = key.publicRing.publicKey
        val gen = PGPSignatureGenerator(
            JcaPGPContentSignerBuilder(master.algorithm, HashAlgorithmTags.SHA256).setProvider("BC"),
            master,
        )
        gen.init(PGPSignature.KEY_REVOCATION, key.keyPair.privateKey)
        val hashed = PGPSignatureSubpacketGenerator().apply {
            setSignatureCreationTime(false, Date())
            setRevocationReason(false, RevocationReasonTags.KEY_RETIRED, "test")
        }.generate()
        gen.setHashedSubpackets(hashed)
        val revocation = gen.generateCertification(master)
        val revoked = PGPPublicKey.addCertification(master, revocation)
        return armor(PGPPublicKeyRing(listOf(revoked)))
    }

    @Test
    fun `proof message is the normalized 5 line UTF-8 contract`() {
        val msg = tokenKeyProofMessage(
            challengeId = "ch-123",
            nonceB64 = "bm9uY2U=",
            fingerprint = "545d85bcc13c9f858a5eb93723885269fe9ce0bc",
            keyId = "23885269fe9ce0bc",
        )
        val expected = listOf(
            "rga-token-key:v1",
            "ch-123",
            "bm9uY2U=",
            "545D85BCC13C9F858A5EB93723885269FE9CE0BC",
            "23885269FE9CE0BC",
        ).joinToString("\n")
        assertEquals(expected, String(msg, Charsets.UTF_8))
        assertTrue(msg.last() != '\n'.code.toByte())
        assertEquals(5, msg.count { it == '\n'.code.toByte() } + 1)
    }

    @Test
    fun `key id is derived from the last 16 hex digits`() {
        val fpr = "545D85BCC13C9F858A5EB93723885269FE9CE0BC"
        assertEquals("23885269FE9CE0BC", keyIdFromFingerprint(fpr))
        assertEquals("23885269FE9CE0BC", keyIdFromFingerprint(fpr.lowercase()))
        assertThrows(IllegalArgumentException::class.java) { keyIdFromFingerprint("not-a-fingerprint") }
    }

    @Test
    fun `key id converts to unsigned 64 bit long`() {
        val expected = java.lang.Long.parseUnsignedLong("F123456789ABCDEF", 16)
        assertEquals(expected, keyIdToLong("f123456789abcdef"))
        assertThrows(IllegalArgumentException::class.java) { keyIdToLong("1234") }
    }

    @Test
    fun `parses the openpgpjs public key fixture`() {
        val parsed = parsePublicKey(publicKeyFixture())
        val expectedFpr = File("../../internal/e2e/testdata/openpgpjs-fingerprint.txt").readText().trim().uppercase()
        assertEquals(
            ParsedPublicKey(
                fingerprint = expectedFpr,
                keyId = expectedFpr.takeLast(16),
                primaryUserId = "Fixture User <fixture@example.com>",
            ),
            parsed,
        )
    }

    @Test
    fun `rejects anything that is not exactly one key ring`() {
        val one = publicKeyFixture()
        assertThrows(IllegalArgumentException::class.java) {
            parsePublicKey(one + "\n" + one)
        }
        assertThrows(IllegalArgumentException::class.java) {
            parsePublicKey("not a pgp key")
        }
    }

    @Test
    fun `rejects secret key blocks alone or concatenated with a public key`() {
        val key = generateKey()
        val publicArmored = armor(key.publicRing)
        val secretArmored = armorSecret(key.secretRing)
        assertThrows(IllegalArgumentException::class.java) {
            parsePublicKey(secretArmored)
        }
        assertThrows(IllegalArgumentException::class.java) {
            parsePublicKey(publicArmored + "\n" + secretArmored)
        }
        assertThrows(IllegalArgumentException::class.java) {
            rearmorPublicKey(publicArmored + "\n" + secretArmored)
        }
        assertThrows(IllegalArgumentException::class.java) {
            parsePublicKey(publicArmored.trimEnd() + "\n-----BEGIN PGP PRIVATE KEY BLOCK-----\nAAAA\n-----END PGP PRIVATE KEY BLOCK-----\n")
        }
    }

    @Test
    fun `rearmor emits only the validated public key ring`() {
        val key = generateKey()
        val input = armor(key.publicRing)
        val rearmed = rearmorPublicKey(input)
        assertEquals(parsePublicKey(input), parsePublicKey(rearmed))
        assertTrue(rearmed.startsWith("-----BEGIN PGP PUBLIC KEY BLOCK-----"))
        assertEquals(1, Regex("-----BEGIN PGP PUBLIC KEY BLOCK-----").findAll(rearmed).count())
        assertFalse(rearmed.contains("PRIVATE KEY BLOCK"))
        assertFalse(rearmed.contains("SECRET KEY BLOCK"))
    }

    @Test
    fun `rejects revoked keys`() {
        val key = generateKey()
        val revoked = revokedArmored(key)
        assertThrows(IllegalArgumentException::class.java) {
            parsePublicKey(revoked)
        }
    }

    @Test
    fun `rejects expired keys`() {
        val old = Date(System.currentTimeMillis() - 86_400_000L)
        val key = generateKey(creation = old, expireSeconds = 3600)
        val armored = armor(key.publicRing)
        assertThrows(IllegalArgumentException::class.java) {
            parsePublicKey(armored)
        }
    }

    @Test
    fun `rejects a key ring with no signable key`() {
        val key = generateKey(keyFlags = PGPKeyFlags.CAN_CERTIFY)
        assertThrows(IllegalArgumentException::class.java) {
            parsePublicKey(armor(key.publicRing))
        }
    }

    @Test
    fun `accepts a signing subkey even when the primary key only certifies`() {
        val key = generateKey(
            keyFlags = PGPKeyFlags.CAN_CERTIFY,
            subkeyFlags = PGPKeyFlags.CAN_SIGN,
        )
        val parsed = parsePublicKey(armor(key.publicRing))
        assertEquals("Test User <test@example.com>", parsed.primaryUserId)
    }

    @Test
    fun `validates an armored detached signature`() {
        val signatures = parseArmoredSignature(signatureFixture())
        assertTrue(signatures.isNotEmpty())
    }

    @Test
    fun `rejects malformed or contaminated armored signatures`() {
        val valid = signatureFixture()
        assertThrows(IllegalArgumentException::class.java) { parseArmoredSignature("") }
        assertThrows(IllegalArgumentException::class.java) { parseArmoredSignature("not a signature") }
        assertThrows(IllegalArgumentException::class.java) { parseArmoredSignature("junk\n$valid") }
        assertThrows(IllegalArgumentException::class.java) { parseArmoredSignature(valid + "\n" + publicKeyFixture()) }
        assertThrows(IllegalArgumentException::class.java) { parseArmoredSignature(valid + valid) }
        assertThrows(IllegalArgumentException::class.java) {
            parseArmoredSignature("-----BEGIN PGP SIGNATURE-----\nAAAA\n-----END PGP SIGNATURE-----")
        }
        assertThrows(IllegalArgumentException::class.java) {
            parseArmoredSignature(valid.replace("-----END PGP SIGNATURE-----", "-----END PGP PUBLIC KEY BLOCK-----"))
        }
        // 公開鍵のパケットを署名 armor に偽装しても、パース結果が署名でなければ拒否する。
        val publicAsSignature = publicKeyFixture().replace("PUBLIC KEY BLOCK", "SIGNATURE")
        assertThrows(IllegalArgumentException::class.java) {
            parseArmoredSignature(publicAsSignature)
        }
    }
}

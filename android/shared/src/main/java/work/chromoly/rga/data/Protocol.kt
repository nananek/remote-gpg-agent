package work.chromoly.rga.data

import kotlinx.serialization.Serializable

@Serializable
data class Me(
    val authenticated: Boolean = false,
    val credentialCount: Int = 0,
    val credentialId: String? = null,
    val hasVault: Boolean? = null,
)

@Serializable
data class KeyMeta(
    val keyId: String,
    val fingerprint: String,
    val label: String = "",
    val publicKeyArmored: String = "",
    /** 鍵の種類。vault 鍵は空、OpenKeychain のセキュリティキーは "token"。 */
    val signer: String = "",
)

@Serializable
data class Envelope(
    val credentialId: String,
    val keyId: String,
    val hkdfSaltB64: String,
    val ivB64: String,
    val ciphertextB64: String,
)

@Serializable
data class CredentialMeta(val credentialId: String, val label: String = "")

@Serializable
data class VaultState(
    val credentialId: String = "",
    val credentials: List<CredentialMeta> = emptyList(),
    val keys: List<KeyMeta> = emptyList(),
    val envelopes: List<Envelope> = emptyList(),
)

@Serializable
data class PendingRequest(
    val id: String,
    val purpose: String = "",
    val description: String = "",
    val clientName: String = "",
    val clientProcess: String = "",
    val clientUser: String = "",
    val clientArgv: String = "",
    val keyFingerprint: String = "",
    val mode: String = "digest",
    val dataSha256: String = "",
    val dataSize: Int = 0,
    val dataPreviewB64: String = "",
    val dataAvailable: Boolean = false,
    val textMode: Boolean = false,
    val digestB64: String = "",
    val sigMetaB64: String = "",
    val preview: String = "",
    val createdAt: String = "",
    val expiresAt: String = "",
)

@Serializable
data class PendingResponse(
    val requests: List<PendingRequest> = emptyList(),
    val serverNow: String = "",
)

@Serializable
data class CeremonyOptions(
    val ceremonyId: String,
    val options: kotlinx.serialization.json.JsonObject,
)

@Serializable
data class Registered(val credentialId: String)

@Serializable
data class SignedResult(
    val status: String = "",
    val signatureB64: String? = null,
    val signatureArmored: String? = null,
    val deniedReason: String? = null,
)

@Serializable
data class TokenKeyChallenge(
    val challengeId: String,
    val nonceB64: String,
    val expiresAt: String = "",
)

@Serializable
data class TokenKeyRegisterRequest(
    val challengeId: String,
    val label: String,
    val publicKeyArmored: String,
    val proofArmored: String,
)

@Serializable
data class TokenKeyInfo(
    val keyId: String = "",
    val fingerprint: String = "",
    val signer: String = "token",
    val label: String = "",
)

/** 端末に保存する token 鍵の情報。秘密ではないので暗号化 blob には混ぜない。 */
@Serializable
data class StoredTokenKey(
    val fingerprint: String,
    val keyId: String,
    val label: String = "",
)

/** envelope を開けて出てくる JSON（PWA の seal() と同じ形）。 */
@Serializable
data class UnsealedKey(
    val secret: String,
    val revocation: String = "",
)

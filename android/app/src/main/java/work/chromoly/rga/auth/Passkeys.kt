package work.chromoly.rga.auth

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.security.MessageDigest
import java.util.Base64

/**
 * パスキーを Credential Manager から取る。
 *
 * origin はサイトの URL ではなく `android:apk-key-hash:<b64url(sha256(署名証明書))>`。
 * RP ID はホスト名のままなので、サーバはこの origin を追加で受け入れる必要がある。
 */
class Passkeys(private val context: Context, private val serverUrl: String) {
    private val cm = CredentialManager.create(context)
    private val json = Json { ignoreUnknownKeys = true }

    val rpId: String = runCatching { java.net.URI(serverUrl).host ?: "" }.getOrDefault("")

    fun apkKeyHash(): String {
        val pm = context.packageManager
        val info = if (Build.VERSION.SDK_INT >= 33) {
            pm.getPackageInfo(context.packageName, PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        }
        val cert = info.signingInfo?.apkContentsSigners?.firstOrNull()?.toByteArray()
            ?: throw IllegalStateException("署名証明書が取れません")
        val digest = MessageDigest.getInstance("SHA-256").digest(cert)
        return "android:apk-key-hash:" + Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
    }

    /** server の options（publicKey の中身）を Credential Manager 用の JSON に作り直す。 */
    private fun requestJson(options: JsonObject, kind: Kind): String {
        val pk = (options["publicKey"] as? JsonObject) ?: options
        val extensions = (pk["extensions"] as? JsonObject)?.let { ext ->
            val prf = ext["prf"] as? JsonObject
            if (prf == null) null else buildJsonObject {
                put("prf", buildJsonObject {
                    val first = (prf["eval"] as? JsonObject)?.get("first")?.jsonPrimitive?.content
                        ?: (prf["first"])?.jsonPrimitive?.content
                    if (first != null) put("eval", buildJsonObject { put("first", JsonPrimitive(first)) })
                })
            }
        }

        val challenge = pk["challenge"]!!.jsonPrimitive.content

        if (kind == Kind.Assert) {
            val allow = (pk["allowCredentials"] as? kotlinx.serialization.json.JsonArray)?.mapNotNull { e ->
                val o = e as? JsonObject ?: return@mapNotNull null
                buildJsonObject {
                    put("type", JsonPrimitive(o["type"]?.jsonPrimitive?.content ?: "public-key"))
                    o["id"]?.let { put("id", JsonPrimitive(it.jsonPrimitive.content)) }
                    val transports = o["transports"] ?: o["transport"]
                    if (transports != null) put("transports", transports)
                }
            } ?: emptyList()

            return buildJsonObject {
                put("challenge", JsonPrimitive(challenge))
                put("rpId", JsonPrimitive((pk["rpId"] as? JsonPrimitive)?.content ?: rpId))
                put("allowCredentials", kotlinx.serialization.json.JsonArray(allow))
                put("userVerification", JsonPrimitive("required"))
                put("timeout", JsonPrimitive(60000))
                if (extensions != null) put("extensions", extensions)
            }.toString()
        }

        val rp = pk["rp"]!!.jsonObject
        val user = pk["user"]!!.jsonObject
        val params = pk["pubKeyCredParams"] ?: kotlinx.serialization.json.JsonArray(
            listOf(
                buildJsonObject {
                    put("type", JsonPrimitive("public-key"))
                    put("alg", JsonPrimitive(-8))
                },
                buildJsonObject {
                    put("type", JsonPrimitive("public-key"))
                    put("alg", JsonPrimitive(-7))
                },
            ),
        )
        val exclude = (pk["excludeCredentials"] as? kotlinx.serialization.json.JsonArray)?.mapNotNull { e ->
            val o = e as? JsonObject ?: return@mapNotNull null
            buildJsonObject {
                put("type", JsonPrimitive("public-key"))
                o["id"]?.let { put("id", JsonPrimitive(it.jsonPrimitive.content)) }
            }
        } ?: emptyList()

        return buildJsonObject {
            put("rp", buildJsonObject {
                put("id", JsonPrimitive(rp["id"]?.jsonPrimitive?.content ?: rpId))
                put("name", JsonPrimitive(rp["name"]?.jsonPrimitive?.content ?: "remote-gpg-agent"))
            })
            put("user", buildJsonObject {
                put("id", JsonPrimitive(user["id"]!!.jsonPrimitive.content))
                put("name", JsonPrimitive(user["name"]?.jsonPrimitive?.content ?: "rga-user"))
                put("displayName", JsonPrimitive(user["displayName"]?.jsonPrimitive?.content ?: "remote-gpg-agent"))
            })
            put("challenge", JsonPrimitive(challenge))
            put("pubKeyCredParams", params)
            put("timeout", JsonPrimitive(60000))
            put("excludeCredentials", kotlinx.serialization.json.JsonArray(exclude))
            put("authenticatorSelection", buildJsonObject {
                put("residentKey", JsonPrimitive("required"))
                put("requireResidentKey", JsonPrimitive(true))
                put("userVerification", JsonPrimitive("required"))
            })
            put("attestation", JsonPrimitive("none"))
            if (extensions != null) put("extensions", extensions)
        }.toString()
    }

    /** ログイン（assertion）。PRF 出力と、PRF の結果を落とした response JSON を返す。 */
    suspend fun login(options: JsonObject): Assertion {
        val req = GetCredentialRequest(listOf(GetPublicKeyCredentialOption(requestJson(options, Kind.Assert))))
        val resp = cm.getCredential(context, req)
        val cred = resp.credential as? PublicKeyCredential
            ?: throw IllegalStateException("パスキーが返りませんでした")
        val raw = json.parseToJsonElement(cred.authenticationResponseJson).jsonObject
        val prf = ((raw["clientExtensionResults"] as? JsonObject)?.get("prf") as? JsonObject)
        val first = ((prf?.get("results") as? JsonObject)?.get("first"))?.jsonPrimitive?.content
            ?: throw IllegalStateException("このパスキーは PRF の出力を返しませんでした")
        val prfOutput = Base64.getUrlDecoder().decode(first.trimEnd('='))
        return Assertion(
            credentialId = raw["id"]!!.jsonPrimitive.content,
            prfOutput = prfOutput,
            responseJson = stripPrfResults(raw),
        )
    }

    /** パスキー追加（attestation）。PRF が有効かを返す。 */
    suspend fun register(options: JsonObject): Registration {
        val resp = cm.createCredential(context, CreatePublicKeyCredentialRequest(requestJson(options, Kind.Create)))
        val cred = resp as? androidx.credentials.CreatePublicKeyCredentialResponse
            ?: throw IllegalStateException("パスキーが作成されませんでした")
        val raw = json.parseToJsonElement(cred.registrationResponseJson).jsonObject
        val enabled = ((raw["clientExtensionResults"] as? JsonObject)?.get("prf") as? JsonObject)
            ?.get("enabled")?.jsonPrimitive?.content?.toBoolean() == true
        return Registration(
            credentialId = raw["id"]!!.jsonPrimitive.content,
            prfEnabled = enabled,
            responseJson = raw.toString(),
        )
    }

    private fun stripPrfResults(raw: JsonObject): String {
        val ext = raw["clientExtensionResults"] as? JsonObject ?: return raw.toString()
        val prf = ext["prf"] as? JsonObject
        val cleaned = buildJsonObject {
            prf?.get("enabled")?.let { put("prf", buildJsonObject { put("enabled", it) }) }
        }
        val copy = JsonObject(raw.toMutableMap().apply { put("clientExtensionResults", cleaned) })
        return copy.toString()
    }

    data class Assertion(val credentialId: String, val prfOutput: ByteArray, val responseJson: String)

    data class Registration(val credentialId: String, val prfEnabled: Boolean, val responseJson: String)

    private enum class Kind { Create, Assert }
}

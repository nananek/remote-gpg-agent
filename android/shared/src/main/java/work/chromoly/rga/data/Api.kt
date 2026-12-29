package work.chromoly.rga.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import work.chromoly.rga.crypto.B64
import kotlinx.serialization.json.Json
import okhttp3.Call
import okhttp3.Callback
import okhttp3.ConnectionPool
import okhttp3.Cookie
import okhttp3.CookieJar
import okhttp3.HttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

/**
 * rga-server の PWA 面（443）をそのまま使う。セッションは Cookie なので
 * OkHttp の CookieJar に預け、mTLS は使わない（証明書はマシン client 用）。
 */
class Api(baseUrl: String, private val clientName: String = "android") {
    val base: String = baseUrl.trim().trimEnd('/')

    /** 端末のデバイストークン。解錠後に設定する。 */
    var token: String? = null

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        explicitNulls = false
    }

    private val cookieJar = object : CookieJar {
        private val store = mutableMapOf<String, List<Cookie>>()
        override fun saveFromResponse(url: HttpUrl, cookies: List<Cookie>) {
            store[url.host] = cookies
        }

        override fun loadForRequest(url: HttpUrl): List<Cookie> = store[url.host].orEmpty()
    }

    private val client = OkHttpClient.Builder()
        .connectionPool(sharedPool)
        .cookieJar(cookieJar)
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(120, TimeUnit.SECONDS)
        .build()

    private fun request(path: String): Request.Builder {
        val b = Request.Builder()
            .url(base + path)
            .header("x-rga-client", clientName)
        token?.let { b.header("authorization", "Bearer $it") }
        return b
    }

    private fun body(text: String?) = (text ?: "").toRequestBody("application/json".toMediaType())

    private suspend fun call(method: String, path: String, payload: String? = null, headers: Map<String, String> = emptyMap()): String =
        withContext(Dispatchers.IO) {
            val b = request(path)
            headers.forEach { (k, v) -> b.header(k, v) }
            when (method) {
                "GET" -> b.get()
                "POST" -> b.post(body(payload))
                "DELETE" -> b.delete()
                else -> error("unsupported method $method")
            }
            client.newCall(b.build()).execute().use { resp ->
                val text = resp.body.string()
                if (!resp.isSuccessful) {
                    val msg = runCatching {
                        json.parseToJsonElement(text).let { el ->
                            (el as? kotlinx.serialization.json.JsonObject)
                                ?.get("error")?.let { it as? kotlinx.serialization.json.JsonPrimitive }?.content
                        }
                    }.getOrNull()
                    throw ApiException(msg ?: "HTTP ${resp.code}", resp.code)
                }
                text
            }
        }

    suspend fun me(): Me = json.decodeFromString(call("GET", "/api/v1/auth/me"))

    suspend fun logout() {
        call("POST", "/api/v1/auth/logout", "{}")
    }

    suspend fun loginOptions(): CeremonyOptions =
        json.decodeFromString(call("POST", "/api/v1/auth/login/options", "{}"))

    suspend fun loginVerify(ceremonyId: String, responseJson: String): Registered {
        val payload = json.encodeToString(
            kotlinx.serialization.json.JsonObject.serializer(),
            kotlinx.serialization.json.buildJsonObject {
                put("ceremonyId", kotlinx.serialization.json.JsonPrimitive(ceremonyId))
                put("response", json.parseToJsonElement(responseJson))
            },
        )
        return json.decodeFromString(call("POST", "/api/v1/auth/login/verify", payload))
    }

    suspend fun registerOptions(bootstrap: String?): CeremonyOptions =
        json.decodeFromString(
            call(
                "POST",
                "/api/v1/auth/register/options",
                "{}",
                if (bootstrap.isNullOrEmpty()) emptyMap() else mapOf("x-rga-bootstrap" to bootstrap),
            ),
        )

    suspend fun registerVerify(ceremonyId: String, responseJson: String, label: String, bootstrap: String?): Registered {
        val payload = json.encodeToString(
            kotlinx.serialization.json.JsonObject.serializer(),
            kotlinx.serialization.json.buildJsonObject {
                put("ceremonyId", kotlinx.serialization.json.JsonPrimitive(ceremonyId))
                put("response", json.parseToJsonElement(responseJson))
                put("label", kotlinx.serialization.json.JsonPrimitive(label))
                put("envelopes", kotlinx.serialization.json.JsonArray(emptyList()))
            },
        )
        return json.decodeFromString(
            call(
                "POST",
                "/api/v1/auth/register/verify",
                payload,
                if (bootstrap.isNullOrEmpty()) emptyMap() else mapOf("x-rga-bootstrap" to bootstrap),
            ),
        )
    }

    suspend fun state(): VaultState = json.decodeFromString(call("GET", "/api/v1/state"))

    suspend fun pending(): PendingResponse = json.decodeFromString(call("GET", "/api/v1/requests?status=pending"))

    /** 小さいデータの署名対象本体。承認直前に digest を検算するために取る。 */
    suspend fun requestData(id: String): ByteArray = withContext(Dispatchers.IO) {
        val b = request("/api/v1/requests/$id/data")
        client.newCall(b.build()).execute().use { resp ->
            if (!resp.isSuccessful) throw ApiException("HTTP ${resp.code}", resp.code)
            resp.body.bytes()
        }
    }

    /**
     * token 鍵（OpenKeychain のセキュリティキー）の登録チャレンジを取る。
     */
    suspend fun tokenKeyChallenge(): TokenKeyChallenge =
        json.decodeFromString(call("POST", "/api/v1/token-keys/challenge", "{}"))

    /**
     * OpenKeychain で作った公開鍵と、チャレンジへの detached 署名をサーバへ登録する。
     */
    suspend fun registerTokenKey(
        challengeId: String,
        label: String,
        publicKeyArmored: String,
        proofArmored: String,
    ): TokenKeyInfo {
        val payload = json.encodeToString(
            TokenKeyRegisterRequest.serializer(),
            TokenKeyRegisterRequest(
                challengeId = challengeId,
                label = label,
                publicKeyArmored = publicKeyArmored,
                proofArmored = proofArmored,
            ),
        )
        return json.decodeFromString(call("POST", "/api/v1/token-keys", payload))
    }

    /** data モードの要求に対する armored detached 署名を送る。 */
    suspend fun signArmored(id: String, signatureArmored: String): SignedResult {
        val payload = json.encodeToString(
            kotlinx.serialization.json.JsonObject.serializer(),
            kotlinx.serialization.json.buildJsonObject {
                put("signatureArmored", kotlinx.serialization.json.JsonPrimitive(signatureArmored))
            },
        )
        return json.decodeFromString(call("POST", "/api/v1/requests/$id/sign", payload))
    }

    /**
     * data モードの要求本体を dest へストリーミングし、サイズと SHA-256 を検算する。
     * 不一致なら例外を投げ、書きかけの dest は残さない。
     */
    suspend fun requestDataToFile(
        id: String,
        dest: File,
        expectedSize: Int,
        expectedSha256: String,
    ) = withContext(Dispatchers.IO) {
        dest.parentFile?.mkdirs()
        val b = request("/api/v1/requests/$id/data")
        try {
            client.newCall(b.build()).execute().use { resp ->
                if (!resp.isSuccessful) {
                    val text = resp.body.string()
                    val msg = runCatching {
                        json.parseToJsonElement(text).let { el ->
                            (el as? kotlinx.serialization.json.JsonObject)
                                ?.get("error")?.let { it as? kotlinx.serialization.json.JsonPrimitive }?.content
                        }
                    }.getOrNull()
                    throw ApiException(msg ?: "HTTP ${resp.code}", resp.code)
                }
                val digest = MessageDigest.getInstance("SHA-256")
                var total = 0L
                resp.body.byteStream().use { input ->
                    FileOutputStream(dest).use { output ->
                        val buf = ByteArray(64 * 1024)
                        while (true) {
                            val n = input.read(buf)
                            if (n < 0) break
                            if (n == 0) continue
                            total += n
                            digest.update(buf, 0, n)
                            output.write(buf, 0, n)
                        }
                    }
                }
                if (total != expectedSize.toLong()) {
                    throw IOException(
                        "要求のデータ長が一致しません（期待 $expectedSize、実際 $total）",
                    )
                }
                val actual = B64.hex(digest.digest())
                if (expectedSha256.isEmpty() || !actual.equals(expectedSha256.trim(), ignoreCase = true)) {
                    throw IOException("要求のデータの SHA-256 が一致しません")
                }
            }
        } catch (e: Throwable) {
            runCatching { dest.delete() }
            throw e
        }
    }

    suspend fun sign(id: String, signatureB64: String): SignedResult {
        val payload = json.encodeToString(
            kotlinx.serialization.json.JsonObject.serializer(),
            kotlinx.serialization.json.buildJsonObject {
                put("signatureB64", kotlinx.serialization.json.JsonPrimitive(signatureB64))
            },
        )
        return json.decodeFromString(call("POST", "/api/v1/requests/$id/sign", payload))
    }

    suspend fun deny(id: String, reason: String) {
        val payload = json.encodeToString(
            kotlinx.serialization.json.JsonObject.serializer(),
            kotlinx.serialization.json.buildJsonObject {
                put("reason", kotlinx.serialization.json.JsonPrimitive(reason))
            },
        )
        call("POST", "/api/v1/requests/$id/deny", payload)
    }

    /** 登録時に PWA が預けた自分のブロブを取る（1 回だけ）。 */
    suspend fun deviceBlob(deviceId: String): DeviceBlob =
        json.decodeFromString(call("GET", "/api/v1/device/$deviceId/blob"))

    /** 通知に使う FCM トークンを登録する（サーバ側は /api/v1/push/fcm）。 */
    suspend fun registerFcm(token: String, label: String) {
        val payload = json.encodeToString(
            kotlinx.serialization.json.JsonObject.serializer(),
            kotlinx.serialization.json.buildJsonObject {
                put("token", kotlinx.serialization.json.JsonPrimitive(token))
                put("label", kotlinx.serialization.json.JsonPrimitive(label))
            },
        )
        call("POST", "/api/v1/push/fcm", payload)
    }

    /** 自分宛てのテスト通知。FCM の登録と配信が生きているかを確かめる。 */
    suspend fun selfTestPush(): PushTestResult = json.decodeFromString(call("POST", "/api/v1/push/self", "{}"))

    companion object {
        // Api インスタンスを作り直しても接続を使い回す。解錠後に走る最初の
        // pending() が DNS / TCP / TLS をやり直さないようにするため。
        private val sharedPool = ConnectionPool()

        private val warmupClient = OkHttpClient.Builder()
            .connectionPool(sharedPool)
            .connectTimeout(5, TimeUnit.SECONDS)
            .callTimeout(8, TimeUnit.SECONDS)
            .build()

        /**
         * 認証なしで /healthz を叩き、DNS / TCP / TLS と Tailscale の起床を
         * 先に済ませる。ロック中や FCM サービスからも呼べる。
         */
        fun warmup(baseUrl: String) {
            val base = baseUrl.trim().trimEnd('/')
            if (!base.startsWith("https://")) return
            val req = Request.Builder().url("$base/healthz").get().build()
            warmupClient.newCall(req).enqueue(object : Callback {
                override fun onFailure(call: Call, e: IOException) {
                    // 温められなくても本処理には影響させない。
                }

                override fun onResponse(call: Call, response: Response) {
                    response.close()
                }
            })
        }
    }
}

@kotlinx.serialization.Serializable
data class PushTestResult(val tokens: Int = 0, val sent: Int = 0)

class ApiException(message: String, val code: Int) : Exception(message)

@kotlinx.serialization.Serializable
data class DeviceBlob(val label: String = "", val blobB64: String = "")

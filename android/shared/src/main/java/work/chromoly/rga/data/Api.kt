package work.chromoly.rga.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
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
import java.io.IOException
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

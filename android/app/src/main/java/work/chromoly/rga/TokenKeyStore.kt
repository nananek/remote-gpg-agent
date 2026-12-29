package work.chromoly.rga

import android.content.Context
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import work.chromoly.rga.data.StoredTokenKey

/**
 * OpenKeychain のセキュリティキーで登録した token 鍵の情報（fingerprint / keyId / label）。
 * 公開情報だけなので DeviceStore の生体認証保護つき blob には混ぜず、別 prefs に JSON で持つ。
 */
class TokenKeyStore(context: Context) {
    private val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }
    private val serializer = ListSerializer(StoredTokenKey.serializer())

    fun list(): List<StoredTokenKey> {
        val raw = prefs.getString(KEY_KEYS, null) ?: return emptyList()
        return runCatching { json.decodeFromString(serializer, raw) }.getOrDefault(emptyList())
    }

    fun find(fingerprint: String): StoredTokenKey? {
        val wanted = fingerprint.trim()
        if (wanted.isEmpty()) return null
        return list().firstOrNull { it.fingerprint.equals(wanted, ignoreCase = true) }
    }

    fun add(key: StoredTokenKey) {
        val normalized = key.copy(
            fingerprint = key.fingerprint.trim().uppercase(),
            keyId = key.keyId.trim().uppercase(),
        )
        val rest = list().filterNot { it.fingerprint.equals(normalized.fingerprint, ignoreCase = true) }
        val next = listOf(normalized) + rest
        prefs.edit().putString(KEY_KEYS, json.encodeToString(serializer, next)).apply()
    }

    companion object {
        private const val PREFS = "rga_token_keys"
        private const val KEY_KEYS = "token_keys"
    }
}

package work.chromoly.rga.crypto

import java.util.Base64

object B64 {
    private val url = Base64.getUrlEncoder().withoutPadding()
    private val urlDecoder = Base64.getUrlDecoder()
    private val std = Base64.getEncoder()
    private val stdDecoder = Base64.getDecoder()

    fun urlEncode(bytes: ByteArray): String = url.encodeToString(bytes)
    fun urlDecode(s: String): ByteArray = urlDecoder.decode(s.trim().trimEnd('='))
    fun encode(bytes: ByteArray): String = std.encodeToString(bytes)
    fun decode(s: String): ByteArray = stdDecoder.decode(s)
    fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02X".format(it) }
}

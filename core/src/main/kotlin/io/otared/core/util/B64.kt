package io.otared.core.util

import java.io.ByteArrayOutputStream

/** Flexible base64 helpers tolerant of missing padding, URL-safe alphabets and whitespace. */
object B64 {
    private fun decodeInternal(input: String, urlSafe: Boolean): ByteArray {
        val raw = input.replace("\n", "").replace("\r", "").trim()
            .replace('-', '+').replace('_', '/')
        val padded = raw + "=".repeat((4 - raw.length % 4) % 4)
        return java.util.Base64.getDecoder().decode(padded)
    }

    fun decode(input: String): String? = try {
        String(decodeInternal(input, false), Charsets.UTF_8)
    } catch (_: Exception) {
        null
    }

    fun decodeBytes(input: String): ByteArray? = try {
        decodeInternal(input, false)
    } catch (_: Exception) {
        null
    }

    fun encode(data: ByteArray): String = java.util.Base64.getEncoder().encodeToString(data)

    /** Some subscriptions (x-ui/3x-ui) wrap the whole body in two base64 layers. */
    fun decodeFlexible(input: String): String? {
        val first = decode(input) ?: return null
        val second = decode(first.trim())
        return second ?: first
    }
}

fun String.hexToBytes(): ByteArray {
    val clean = this.trim()
    require(clean.length % 2 == 0) { "hex string has odd length" }
    return ByteArray(clean.length / 2) { i ->
        ((Character.digit(clean[i * 2], 16) shl 4) + Character.digit(clean[i * 2 + 1], 16)).toByte()
    }
}

fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }

/** Percent-decoding without throwing on malformed sequences. */
fun safeUrlDecode(s: String): String = try {
    java.net.URLDecoder.decode(s, Charsets.UTF_8)
} catch (_: Exception) {
    s
}

fun safeUrlEncode(s: String): String = try {
    java.net.URLEncoder.encode(s, Charsets.UTF_8)
} catch (_: Exception) {
    s
}

fun gzipDecompress(data: ByteArray): ByteArray {
    val out = ByteArrayOutputStream()
    java.util.zip.GZIPInputStream(data.inputStream()).use { gz -> gz.copyTo(out) }
    return out.toByteArray()
}

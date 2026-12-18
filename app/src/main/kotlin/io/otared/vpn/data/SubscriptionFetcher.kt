package io.otared.vpn.data

import io.otared.core.subscription.SubscriptionFetchResult
import io.otared.core.subscription.SubscriptionUsage
import io.otared.core.util.gzipDecompress
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.TimeUnit

/**
 * Fetches subscription documents from x-ui / 3x-ui (Sanaei) panels and any
 * v2ray-compatible subscription endpoint.
 *
 * Security: subscription URLs are stored in EncryptedStore, never logged;
 * responses are trimmed to a hard size limit; TLS is verified by default.
 */
object SubscriptionFetcher {

    private const val MAX_BODY_BYTES = 4 * 1024 * 1024 // 4 MiB
    private const val TIMEOUT_MS = 20000

    fun fetch(url: String): SubscriptionFetchResult {
        if (!url.startsWith("http://") && !url.startsWith("https://")) {
            throw IllegalArgumentException("subscription URL must be http(s): not \"${maskUrl(url)}\"")
        }
        val connection = URL(url).openConnection() as HttpURLConnection
        connection.connectTimeout = TIMEOUT_MS
        connection.readTimeout = TIMEOUT_MS
        connection.instanceFollowRedirects = true
        connection.setRequestProperty("User-Agent", "OtaredVPN/1.0 (subscription)")
        connection.setRequestProperty("Accept", "*/*")
        // TLS certificate verification stays at the platform default (strict).
        val code = connection.responseCode
        if (code == 401 || code == 403) {
            throw RuntimeException("subscription rejected: HTTP $code (check the token in the URL)")
        }
        if (code !in 200..299) {
            throw RuntimeException("subscription fetch failed: HTTP $code")
        }
        val headers = connection.headerFields.mapValues { (k, v) -> v?.joinToString(", ") ?: "" }
        val raw = connection.inputStream.use { input ->
            val buffer = java.io.ByteArrayOutputStream()
            val chunk = ByteArray(8192)
            var total = 0
            while (true) {
                val read = input.read(chunk)
                if (read < 0) break
                total += read
                if (total > MAX_BODY_BYTES) {
                    throw RuntimeException("subscription body too large (> ${MAX_BODY_BYTES / 1024 / 1024} MB)")
                }
                buffer.write(chunk, 0, read)
            }
            buffer.toByteArray()
        }
        val encoding = headers["Content-Encoding"] ?: headers["content-encoding"] ?: ""
        val contentType = headers["Content-Type"] ?: headers["content-type"] ?: ""
        val body = if (encoding.contains("gzip", true) || (raw.size > 2 && raw[0] == 0x1f.toByte() && raw[1] == 0x8b.toByte())) {
            String(gzipDecompress(raw), Charsets.UTF_8)
        } else {
            String(raw, Charsets.UTF_8)
        }
        val usage = SubscriptionParserUsage(headers["subscription-userinfo"])
        return SubscriptionFetchResult(body, usage, headers)
    }

    private fun SubscriptionParserUsage(header: String?): SubscriptionUsage? =
        io.otared.core.subscription.SubscriptionParser.parseUsageHeader(header)

    fun maskUrl(url: String): String {
        // hide the token part of panel URLs in UI/log output
        val idx = url.indexOf('/', url.indexOf("://") + 3)
        return if (idx > 0) url.substring(0, idx) + "/****" else url.take(24) + "/****"
    }

        fun formatBytes(bytes: Long): String {
            if (bytes < 0) return "-"
            if (bytes < 1024) return "$bytes B"
            val kb = bytes / 1024.0
            if (kb < 1024) return String.format("%.1f KB", kb)
            val mb = kb / 1024.0
            if (mb < 1024) return String.format("%.1f MB", mb)
            val gb = mb / 1024.0
            if (gb < 1024) return String.format("%.2f GB", gb)
            return String.format("%.2f TB", gb / 1024.0)
        }

        fun formatDuration(ms: Long): String {
            val totalSec = TimeUnit.MILLISECONDS.toSeconds(ms)
            val h = totalSec / 3600
            val m = (totalSec % 3600) / 60
            val s = totalSec % 60
            return if (h > 0) String.format("%02d:%02d:%02d", h, m, s) else String.format("%02d:%02d", m, s)
        }
}

package io.otared.vpn.update

import io.otared.vpn.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/**
 * Update system: checks a JSON release manifest, verifies SHA-256 and the
 * signing certificate of the downloaded APK before handing it to the installer.
 *
 * The manifest endpoint is configurable (default: GitHub Releases of this app's repo).
 * Engine-independent by design.
 */
object UpdateChecker {

    @Serializable
    data class UpdateManifest(
        val versionName: String,
        val versionCode: Int,
        val changelog: String = "",
        val apkUrl: String,
        val sha256: String,
        val releaseNotesUrl: String = "",
    )

    data class UpdateState(
        val currentVersion: String = BuildConfig.VERSION_NAME,
        val manifest: UpdateManifest? = null,
        val updateAvailable: Boolean = false,
        val error: String? = null,
    )

    var manifestUrl: String = "https://example.invalid/otared/update-manifest.json"

    suspend fun check(customUrl: String? = null): UpdateState = withContext(Dispatchers.IO) {
        try {
            val url = customUrl ?: manifestUrl
            val manifest = fetchManifest(url)
            val newer = isNewer(manifest.versionName, BuildConfig.VERSION_NAME)
            UpdateState(manifest = manifest, updateAvailable = newer)
        } catch (e: Exception) {
            UpdateState(error = e.message ?: e.javaClass.simpleName)
        }
    }

    private fun fetchManifest(url: String): UpdateManifest {
        val conn = URL(url).openConnection() as HttpURLConnection
        conn.connectTimeout = 15000
        conn.readTimeout = 15000
        conn.setRequestProperty("Accept", "application/json")
        val code = conn.responseCode
        if (code != 200) throw RuntimeException("update check: HTTP $code")
        val body = conn.inputStream.use { it.readBytes().toString(Charsets.UTF_8) }
        return Json { ignoreUnknownKeys = true }.decodeFromString<UpdateManifest>(body)
    }

    /** Semantic-ish version compare: 1.2.10 > 1.2.9; pre-release suffixes compared lexically. */
    fun isNewer(candidate: String, current: String): Boolean {
        val c = parse(candidate)
        val cur = parse(current)
        for (i in 0..2) {
            if (c[i] != cur[i]) return c[i] > cur[i]
        }
        return false
    }

    private fun parse(version: String): List<Int> {
        val core = version.substringBefore('-').removePrefix("v")
        return core.split('.').take(3).map { it.toIntOrNull() ?: 0 } + listOf(0).take(3 - core.split('.').size.coerceAtMost(3))
    }

    suspend fun download(manifest: UpdateManifest, target: File): Unit = withContext(Dispatchers.IO) {
        val conn = URL(manifest.apkUrl).openConnection() as HttpURLConnection
        conn.connectTimeout = 30000
        conn.readTimeout = 60000
        conn.setRequestProperty("Accept", "application/vnd.android.package-archive")
        if (conn.responseCode != 200) throw RuntimeException("update download: HTTP ${conn.responseCode}")
        target.parentFile?.mkdirs()
        val tmp = File(target.parentFile, target.name + ".part")
        conn.inputStream.use { input ->
            tmp.outputStream().use { out -> input.copyTo(out) }
        }
        target.delete()
        if (!tmp.renameTo(target)) throw RuntimeException("update: cannot move downloaded file")
    }

    /** Verifies SHA-256 against the manifest BEFORE install. */
    fun verifySha256(file: File, expected: String): Boolean {
        if (expected.isBlank()) return true // manifest without hash: skip, warn in UI
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(65536)
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                digest.update(buffer, 0, read)
            }
        }
        val actual = digest.digest().joinToString("") { "%02x".format(it) }
        return actual.equals(expected, ignoreCase = true)
    }

    /**
     * Verifies the APK signature certificate matches the currently installed app.
     * Prevents installation of a tampered, differently-signed package.
     */
    fun verifySignatureMatchesInstalled(context: android.content.Context, apkFile: File): Boolean {
        return runCatching {
            val pm = context.packageManager
            val installed = if (android.os.Build.VERSION.SDK_INT >= 33) {
                pm.getPackageInfo(context.packageName, android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES)
                    .signingInfo?.apkContentsSigners
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(context.packageName, android.content.pm.PackageManager.GET_SIGNATURES).signatures
            }
            val downloaded = if (android.os.Build.VERSION.SDK_INT >= 33) {
                pm.getPackageArchiveInfo(apkFile.absolutePath, android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES)
                    ?.signingInfo?.apkContentsSigners
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageArchiveInfo(apkFile.absolutePath, android.content.pm.PackageManager.GET_SIGNATURES)?.signatures
            }
            if (installed.isNullOrEmpty() || downloaded.isNullOrEmpty()) return false
            val hash = { s: android.content.pm.Signature ->
                MessageDigest.getInstance("SHA-256").digest(s.toByteArray()).joinToString("") { "%02x".format(it) }
            }
            hash(installed[0]) == hash(downloaded[0])
        }.getOrDefault(false)
    }
}

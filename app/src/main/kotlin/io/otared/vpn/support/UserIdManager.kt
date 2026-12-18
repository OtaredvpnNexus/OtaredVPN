package io.otared.vpn.support

import android.content.Context
import java.security.SecureRandom

/**
 * v2.9.22-license: real user identification.
 *
 * A 4-digit numeric ID (1000-9999) is generated ONCE with SecureRandom on the
 * first launch, stored in private prefs together with the device UUID, and
 * NEVER regenerated — it survives restarts, updates and reboots. The ID is
 * bound to its device ID; both ride in every support message and every
 * license validation so the administrator can tell users apart.
 *
 * Global uniqueness across devices: in seed mode (no backend) uniqueness is
 * per-device by construction. When the optional otared-license-server is
 * configured, /v1/register registers {userId, deviceId} and returns the final
 * ID — if another device already owns that number, the server assigns the
 * next free one and the app adopts it (persisted, still never regenerated).
 */
object UserIdManager {

    private const val PREFS = "otared-identity"
    private const val KEY_USER_ID = "userId"
    private const val KEY_DEVICE_ID = "deviceId"
    private const val KEY_CREATED_AT = "createdAt"

    /** Fast synchronous read — the Support UI and templates call this on the main thread. */
    fun getUserId(context: Context): String {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        var id = prefs.getString(KEY_USER_ID, null)
        if (id == null) {
            id = String.format("%04d", SecureRandom().nextInt(9000) + 1000)
            prefs.edit()
                .putString(KEY_USER_ID, id)
                .putLong(KEY_CREATED_AT, System.currentTimeMillis())
                .apply()
            registerWithBackend(context, id)
        }
        return id
    }

    /** Stable per-install device UUID — shared by the license MAC and support messages. */
    fun deviceId(context: Context): String {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        var id = prefs.getString(KEY_DEVICE_ID, null)
        if (id == null) {
            id = java.util.UUID.randomUUID().toString()
            prefs.edit().putString(KEY_DEVICE_ID, id).apply()
        }
        return id
    }

    /** Backend adoption: the server may reassign a globally unique ID (collision with another device). */
    fun adoptBackendId(context: Context, newId: String) {
        if (!newId.matches(Regex("\\d{4}"))) return
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        if (prefs.getString(KEY_USER_ID, null) != newId) {
            prefs.edit().putString(KEY_USER_ID, newId).apply()
        }
    }

    private fun registerWithBackend(context: Context, id: String) {
        val url = io.otared.vpn.BuildConfig.LICENSE_BACKEND_URL
        if (url.isEmpty()) return
        Thread {
            runCatching {
                val body = org.json.JSONObject()
                    .put("userId", id)
                    .put("deviceId", deviceId(context))
                val conn = java.net.URL(url + "/v1/register").openConnection() as java.net.HttpURLConnection
                try {
                    conn.requestMethod = "POST"
                    conn.connectTimeout = 8000
                    conn.readTimeout = 8000
                    conn.doOutput = true
                    conn.setRequestProperty("Content-Type", "application/json")
                    conn.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
                    if (conn.responseCode in 200..299) {
                        val resp = org.json.JSONObject(conn.inputStream.bufferedReader().readText())
                        android.os.Handler(context.mainLooper).post {
                            runCatching { adoptBackendId(context, resp.optString("userId", id)) }
                        }
                    }
                } finally {
                    conn.disconnect()
                }
            }
        }.start()
    }
}

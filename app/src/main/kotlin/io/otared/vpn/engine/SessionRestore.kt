package io.otared.vpn.engine

import android.content.Context
import io.otared.vpn.data.OvpnRepository
import io.otared.vpn.data.WgTunnelRepository
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File

/**
 * v2.9.22-stable (69): restore a KILLED verified session. The device log
 * (v68) showed HyperOS killing the process 3-16 s after CONNECT; with
 * START_STICKY the system recreates the service and delivers a null intent —
 * a live session marker (written ONLY after a verified CONNECT, cleared on
 * every deliberate stop) then means the tunnel was KILLED, not stopped, and
 * the connect intent is re-emitted through the app's normal start path.
 *
 * The marker is consumed on recovery (one-shot), so the Application-startup
 * check and the service's null-intent check can never double-restore.
 */
object SessionRestore {

    private const val FILE = "session-restore.json"

    /**
     * A marker older than this window is a stale leftover, never restored —
     * the NO AUTO-CONNECT policy (OtaredApplication) forbids auto-connecting
     * a session that died long ago; the sticky-restart path this object
     * serves arrives within seconds of the kill.
     */
    private const val FRESH_WINDOW_MS = 10 * 60_000L

    @Serializable
    private data class Marker(
        val engine: String,    // "singbox" | "wg" | "ovpn"
        val profileId: Long?,  // WireGuard tunnel id / OpenVPN profile id; null = the sing-box selected-profile path
        val connectedAt: Long, // wall-clock ms of the verified CONNECT
    )

    private val json = Json { ignoreUnknownKeys = true }
    private val lock = Any()

    /** Remember a VERIFIED session (called only after real egress, never on core start). */
    fun markActive(context: Context, engine: String, profileId: Long?) {
        synchronized(lock) {
            runCatching {
                write(
                    markerFile(context),
                    Marker(engine, profileId, System.currentTimeMillis()),
                )
            }
        }
    }

    /** Deliberate end (user stop, engine failure, kill-switch) — never restore. */
    fun clear(context: Context) {
        synchronized(lock) {
            runCatching { markerFile(context).delete() }
        }
    }

    /** True when a live verified session was killed (not stopped) and the marker is still fresh. */
    fun recoveryDue(context: Context): Boolean = synchronized(lock) {
        val marker = readMarker(context) ?: return false
        val age = System.currentTimeMillis() - marker.connectedAt
        if (age > FRESH_WINDOW_MS) {
            // stale leftover — a session connected long ago must never
            // auto-connect on a random app open; discard it for good.
            runCatching { markerFile(context).delete() }
            EngineLog.step(context, "session-restore: stale marker discarded (age ${age}ms)")
            return false
        }
        true
    }

    /**
     * Re-emit the connect intent through the app's normal start path for the
     * recorded engine. One-shot: consumes the marker before connecting.
     */
    fun recover(context: Context) {
        val marker = synchronized(lock) {
            val m = readMarker(context) ?: return
            runCatching { markerFile(context).delete() }
            m
        }
        runCatching {
            // v2.9.22-license defense in depth: no session restore on a locked device.
            if (!io.otared.vpn.license.LicenseGate.isUnlocked()) {
                EngineLog.step(context, "session-restore: skipped — license LOCKED")
                return
            }
            when (marker.engine) {
                "ovpn" -> {
                    val profile = marker.profileId
                        ?.let { id -> OvpnRepository.profiles.value.firstOrNull { it.id == id } }
                    if (profile == null) {
                        EngineLog.step(context, "session-restore: ovpn profile ${marker.profileId} no longer exists — not restored")
                        return
                    }
                    EngineLog.step(context, "session-restore: restoring killed OpenVPN session (profile=${profile.name})")
                    OpenVpnEngine.connect(context, profile, null, null)
                }
                "wg" -> {
                    val tunnel = marker.profileId
                        ?.let { id -> WgTunnelRepository.tunnels.value.firstOrNull { it.id == id } }
                    if (tunnel == null) {
                        EngineLog.step(context, "session-restore: wg tunnel ${marker.profileId} no longer exists — not restored")
                        return
                    }
                    EngineLog.step(context, "session-restore: restoring killed WireGuard session (tunnel=${tunnel.name})")
                    WireGuardEngine.connect(context, tunnel)
                }
                else -> {
                    EngineLog.step(context, "session-restore: restoring killed sing-box session (selected profile)")
                    OtaredVpnService.start(context)
                }
            }
        }.onFailure { EngineLog.step(context, "session-restore: recover FAIL: ${it.message}") }
    }

    // ---------- marker persistence (atomic tmp+rename, crash-safe like the repositories) ----------

    private fun markerFile(context: Context): File = File(context.applicationContext.filesDir, FILE)

    private fun readMarker(context: Context): Marker? = runCatching {
        val f = markerFile(context)
        if (!f.exists()) return null
        json.decodeFromString<Marker>(f.readText())
    }.getOrNull()

    private fun write(file: File, marker: Marker) {
        runCatching {
            file.parentFile?.mkdirs()
            val tmp = File(file.parentFile, file.name + ".tmp")
            tmp.writeText(json.encodeToString(marker))
            if (!tmp.renameTo(file)) {
                file.writeText(json.encodeToString(marker))
                runCatching { tmp.delete() }
            }
        }
    }
}

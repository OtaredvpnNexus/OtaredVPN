package io.otared.vpn.engine

import android.content.Context
import java.io.File

/**
 * v78 SAFE-MODE: dead-launch detection. The launch-attempt counter and the
 * crash handler are the FIRST app code that runs — earlier than any store,
 * notification or engine, so even a crash in the first milliseconds is
 * counted and logged. Three consecutive dead launches (launches that never
 * reached their first drawn frame) open safe mode: the app boots MINIMAL
 * (data layer only) and renders SafeModeScreen until the user presses
 * "launch normally". The streak auto-resets after a clean interval (no dead
 * launch within the streak window) and is cleared by the first drawn frame.
 */
object BootGuard {

    private const val FILE = "bootguard-state.txt"

    /** Consecutive dead launches needed to arm safe mode. */
    private const val SAFE_MODE_THRESHOLD = 3

    /**
     * Streak window: dead launches further apart than this are not
     * "consecutive" — the counter self-heals instead of growing forever.
     */
    private const val STREAK_WINDOW_MS = 30 * 60_000L

    /** True while safe mode is armed (minimal boot + SafeModeScreen). */
    @Volatile var safeMode: Boolean = false
        private set

    /**
     * Called from [io.otared.vpn.OtaredApplication.attachBaseContext] — before
     * any store, notification or engine exists. Counts this process creation
     * as a launch attempt; [markUiAlive] proves the launch alive and resets.
     */
    fun markLaunch(context: Context) {
        runCatching {
            val app = context.applicationContext
            if (!isMainProcess(app)) {
                // The :openvpn core process also creates the Application. A
                // service process creation is not an app LAUNCH — mirror the
                // persisted verdict without counting.
                safeMode = readState(app).attempts >= SAFE_MODE_THRESHOLD
                return
            }
            val now = System.currentTimeMillis()
            val state = readState(app)
            var attempts = state.attempts
            if (attempts > 0 && now - state.lastAt > STREAK_WINDOW_MS) attempts = 0
            attempts += 1
            writeState(app, attempts, now)
            safeMode = attempts >= SAFE_MODE_THRESHOLD
            if (safeMode && attempts == SAFE_MODE_THRESHOLD) {
                EngineLog.step(app, "SAFE MODE armed after $attempts consecutive dead launches")
            }
        }.onFailure { safeMode = false }
    }

    /**
     * v2.9.23 FALSE-ALARM FIX: the first drawn frame of a normal boot proves
     * the launch alive — reset the dead-launch streak. (The old build never
     * called this, so the counter grew on every ordinary app open and safe
     * mode latched on the third one with no crash file at all.)
     */
    fun markUiAlive(context: Context) {
        runCatching { writeState(context.applicationContext, 0, 0L) }
        safeMode = false
    }

    /** User pressed "launch normally" on SafeModeScreen — clear the lock so the full boot path runs. */
    fun clearLock(context: Context) {
        runCatching { writeState(context.applicationContext, 0, 0L) }
        safeMode = false
        EngineLog.step(context, "boot: safe-mode lock cleared by the user — full startup resumes")
    }

    // ---------- state file (plain key=value — must work before any store init) ----------

    private class State(val attempts: Int, val lastAt: Long)

    private fun stateFile(context: Context): File = File(context.filesDir, FILE)

    private fun readState(context: Context): State = runCatching {
        val f = stateFile(context)
        if (!f.exists()) return@runCatching State(0, 0L)
        var attempts = 0
        var lastAt = 0L
        f.readLines().forEach { line ->
            val i = line.indexOf('=')
            if (i <= 0) return@forEach
            when (line.substring(0, i).trim()) {
                "attempts" -> attempts = line.substring(i + 1).trim().toIntOrNull() ?: 0
                "lastAt" -> lastAt = line.substring(i + 1).trim().toLongOrNull() ?: 0L
            }
        }
        State(attempts, lastAt)
    }.getOrDefault(State(0, 0L))

    private fun writeState(context: Context, attempts: Int, lastAt: Long) {
        runCatching { stateFile(context).writeText("attempts=$attempts\nlastAt=$lastAt\n") }
    }

    /** True in the default process; false in service processes (e.g. the :openvpn core). */
    private fun isMainProcess(context: Context): Boolean = runCatching {
        val name = File("/proc/self/cmdline").readText().trim().trim('\u0000')
        name.isBlank() || name == context.packageName
    }.getOrDefault(true)
}

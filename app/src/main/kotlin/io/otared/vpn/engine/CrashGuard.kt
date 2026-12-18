package io.otared.vpn.engine

import android.content.Context
import java.io.File

/**
 * Persists the last uncaught exception so it can be reviewed and shared after
 * the app restarts. Native crashes are out of scope here.
 *
 * v78: the guard is installed in attachBaseContext — before any store,
 * notification or engine — so even a crash in the first milliseconds is
 * captured. The optional [onCrash] callback is the self-restart hook: it runs
 * ONLY while safe mode is not armed ([BootGuard.safeMode] — three consecutive
 * dead launches open safe mode, and restarting inside safe mode would loop
 * forever); otherwise the previous handler (system dialog) takes over.
 */
object CrashGuard {
    private const val FILE = "crash-latest.txt"

    fun install(context: Context, onCrash: (() -> Unit)? = null) {
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            runCatching {
                File(context.filesDir, FILE).writeText(
                    buildString {
                        appendLine("time: ${System.currentTimeMillis()}")
                        appendLine("thread: ${thread.name}")
                        appendLine("app: ${context.packageName}")
                        appendLine(throwable.stackTraceToString())
                    }
                )
            }
            if (onCrash != null && !BootGuard.safeMode) {
                onCrash()
            } else {
                previous?.uncaughtException(thread, throwable)
            }
        }
    }

    /**
     * v2.9.22-stable (69): consume the persisted crash on the NEXT launch —
     * surfaces it once in the engine log ("previous session ended in CRASH:
     * …") and clears the file, so the same crash is not re-reported on every
     * later boot.
     */
    fun consume(context: Context): String? {
        val text = latest(context) ?: return null
        clear(context)
        return text
    }

    fun latest(context: Context): String? =
        File(context.filesDir, FILE).takeIf { it.exists() }?.readText()?.take(4000)

    fun clear(context: Context) {
        runCatching { File(context.filesDir, FILE).delete() }
    }
}

package io.otared.vpn.engine

import android.content.Context
import android.os.Build
import android.os.Process
import java.io.File
import java.text.SimpleDateFormat
import java.util.ArrayDeque
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

/**
 * Step-by-step connect diagnostics. Every stage of the engine start path appends
 * a line into an O(1) bounded in-memory ring and coalesces disk flushes onto a
 * dedicated single-thread background executor — zero synchronous flash rewrites
 * on the UI thread while preserving full crash/stop survivability.
 */
object EngineLog {
    private const val FILE = "engine-log.txt"
    private const val MAX_LINES = 300
    private const val FLUSH_DEBOUNCE_MS = 250L

    private val lock = Any()
    private val fmt = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)
    private val ring = ArrayDeque<String>(MAX_LINES)
    @Volatile private var loadedFromDisk = false
    @Volatile private var logFileRef: File? = null
    private var pendingFlush: ScheduledFuture<*>? = null

    private val ioExecutor = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "otared-enginelog-io").apply { isDaemon = true }
    }

    fun step(context: Context, message: String) {
        runCatching {
            val targetFile = File(context.applicationContext.filesDir, FILE)
            val line: String
            val urgent: Boolean
            synchronized(lock) {
                logFileRef = targetFile
                if (!loadedFromDisk) {
                    loadedFromDisk = true
                    if (targetFile.exists()) {
                        runCatching {
                            targetFile.readLines().takeLast(MAX_LINES - 1).forEach { ring.addLast(it) }
                        }
                    }
                }
                line = "${fmt.format(Date())} | $message"
                if (ring.size >= MAX_LINES) ring.removeFirst()
                ring.addLast(line)
                urgent = message.contains("CRASH", true) ||
                    message.contains("FAIL", true) ||
                    message.contains("ABORT", true) ||
                    message.contains("stopped", true)
                scheduleFlushLocked(urgent)
            }
        }
    }

    private fun scheduleFlushLocked(immediate: Boolean) {
        if (immediate) {
            pendingFlush?.cancel(false)
            pendingFlush = null
            val snapshot = ring.joinToString("\n") + "\n"
            val f = logFileRef ?: return
            ioExecutor.execute { runCatching { f.writeText(snapshot) } }
            return
        }
        if (pendingFlush?.isDone == false) return
        pendingFlush = ioExecutor.schedule({
            val (f, snapshot) = synchronized(lock) {
                pendingFlush = null
                val target = logFileRef ?: return@synchronized (null to "")
                target to (ring.joinToString("\n") + "\n")
            }
            if (f != null && snapshot.isNotEmpty()) {
                runCatching { f.writeText(snapshot) }
            }
        }, FLUSH_DEBOUNCE_MS, TimeUnit.MILLISECONDS)
    }

    fun dump(context: Context): String? {
        // The TAIL of the engine log matters: the newest connect attempt is at the
        // end of the file. Read from live in-memory ring when populated (zero stale lag),
        // falling back to disk after a fresh process start.
        val engine = synchronized(lock) {
            if (ring.isNotEmpty()) ring.joinToString("\n").takeLast(8000)
            else File(context.filesDir, FILE).takeIf { it.exists() }?.readText()?.takeLast(8000)
        }
        val native = nativeCrashReport(context)
        val crashBuf = crashBuffer(context)
        val kills = killEvents(context)
        val info = runCatching {
            val pkg = context.packageManager.getPackageInfo(context.packageName, 0)
            "v${pkg.versionName} (${pkg.longVersionCode})"
        }.getOrDefault("v?")
        val header =
            "OtaredVPN $info pid=${Process.myPid()} android=${Build.VERSION.SDK_INT} " +
                "${Build.MANUFACTURER}/${Build.MODEL} (${Build.VERSION.RELEASE})"
        val parts = listOfNotNull(
            header,
            engine?.let { "===== ENGINE LOG (tail, newest session at the end) =====\n$it" },
            native?.let { "===== NATIVE CRASH REPORT (libbox stderr + archived bundles) =====\n$it" },
            crashBuf?.let { "===== SYSTEM CRASH BUFFER (logcat -b crash) =====\n$it" },
            kills?.let { "===== ACTIVITY MANAGER EVENTS for this app (logcat -b events) =====\n$it" },
        )
        return if (parts.size == 1) null else parts.joinToString("\n\n")
    }

    /**
     * JNI aborts ("JNI DETECTED ERROR IN APPLICATION"), native fatal signals
     * ("Fatal signal 11 ... libgojni.so") and Java crashes land in the Android
     * crash log buffer — the only system-side record of a silent native death.
     * The app is allowed to read its own logs, no special permission needed.
     */
    private fun crashBuffer(context: Context): String? = runCatching {
        val proc = ProcessBuilder("logcat", "-b", "crash", "-d", "-v", "time")
            .redirectErrorStream(true)
            .start()
        val out = proc.inputStream.bufferedReader().use { it.readText() }
        proc.waitFor()
        if (out.isBlank()) return@runCatching null
        // Full buffer tail: the tombstone's "Abort message:" line and the native
        // backtrace frames are the decisive evidence; keyword filtering drops
        // exactly those lines (they mention neither the package nor libgojni).
        val tail = out.lines().takeLast(220).joinToString("\n")
        tail.take(10000).ifBlank { null }
    }.getOrNull()

    /**
     * Silent process exits (SIGKILL from LMK, ANR close, user swipe, system)
     * leave no tombstone — but ActivityManager logs am_kill / am_anr /
     * am_proc_died into the events buffer with the reason. This is the only
     * place a killed-but-not-crashed process leaves a trace.
     */
    private fun killEvents(context: Context): String? = runCatching {
        val proc = ProcessBuilder("logcat", "-b", "events", "-d", "-v", "time")
            .redirectErrorStream(true)
            .start()
        val out = proc.inputStream.bufferedReader().use { it.readText() }
        proc.waitFor()
        val pkg = context.packageName
        val relevant = out.lineSequence().filter { it.contains(pkg) }.toList()
        if (relevant.isEmpty()) return@runCatching null
        relevant.takeLast(40).joinToString("\n").take(3000).ifBlank { null }
    }.getOrNull()

    /**
     * libbox redirects Go's native stderr (panic and fatal traces) to
     * CrashReport-.log in the working directory, and at every Setup() archives
     * the previous non-empty log into <workingDir>/crash_reports/<time>/ together
     * with metadata.json (signal, crashedAt) and configuration.json (the exact
     * engine config that was live when the crash happened). The raw file is
     * therefore EMPTY right after a crash+restart — the evidence lives in the
     * archived bundles, which this reader collects (newest first).
     */
    fun nativeCrashReport(context: Context): String? = runCatching {
        val dir = context.getExternalFilesDir(null) ?: return@runCatching null
        val parts = mutableListOf<String>()

        // Current raw stderr target — only non-empty if a panic printed and the
        // app has not yet been restarted (no new Setup() since).
        dir.listFiles { f -> f.name.startsWith("CrashReport-") && f.name.endsWith(".log") }
            ?.maxByOrNull { it.lastModified() }
            ?.takeIf { it.length() > 0 }
            ?.let { raw ->
                parts += "--- raw CrashReport log (current, unarchived) ---\n" +
                    raw.readLines().takeLast(150).joinToString("\n")
            }

        // Archived bundles from previous Setup() cycles, newest first.
        val bundles = File(dir, "crash_reports").listFiles()
            ?.filter { it.isDirectory }
            ?.sortedByDescending { it.name }
            ?: emptyList()
        for (bundle in bundles.take(3)) {
            val section = mutableListOf("bundle ${bundle.name}")
            File(bundle, "metadata.json").takeIf { it.exists() }?.let {
                section += "metadata: " + it.readText().take(800)
            }
            File(bundle, "go.log").takeIf { it.exists() && it.length() > 0 }?.let {
                val lines = it.readLines()
                // The panic message and the crashing goroutine's stack are at the
                // HEAD of go.log; the tail only contains parked goroutines.
                section += "go.log HEAD (panic header + crashing goroutine):\n" +
                    lines.take(60).joinToString("\n")
            }
            File(bundle, "configuration.json").takeIf { it.exists() && it.length() > 0 }?.let {
                section += "configuration.json (first 1500 chars):\n" + it.readText().take(1500)
            }
            if (section.size > 1) parts += section.joinToString("\n")
        }
        parts.joinToString("\n\n").take(16000).ifBlank { null }
    }.getOrNull()

    fun clear(context: Context) {
        synchronized(lock) {
            ring.clear()
            pendingFlush?.cancel(false)
            pendingFlush = null
        }
        ioExecutor.execute { runCatching { File(context.applicationContext.filesDir, FILE).delete() } }
    }
}

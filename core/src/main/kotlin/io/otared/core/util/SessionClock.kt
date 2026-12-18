package io.otared.core.util

/**
 * Monotonic clock for connection timers. Wall clocks (System.currentTimeMillis)
 * jump with NTP/timezone changes and would corrupt elapsed-time display; all
 * session timing goes through [SessionClock]. The provider is injectable so
 * unit tests can drive the clock deterministically.
 */
object SessionClock {

    /**
     * Injectable time source (tests override). Default is System.nanoTime —
     * monotonic on both the JVM and ART, available in the pure-JVM core module.
     */
    @Volatile
    var provider: () -> Long = { java.lang.System.nanoTime() / 1_000_000 }

    fun now(): Long = provider()

    /** Elapsed milliseconds since [startedAt] (a value from [now]), floor 0. */
    fun since(startedAt: Long): Long = (now() - startedAt).coerceAtLeast(0)

    /** Formats milliseconds as h:mm:ss or mm:ss. */
    fun format(ms: Long): String {
        val total = (ms / 1000).coerceAtLeast(0)
        val h = total / 3600
        val m = (total % 3600) / 60
        val s = total % 60
        return if (h > 0) "%d:%02d:%02d".format(h, m, s) else "%02d:%02d".format(m, s)
    }
}

package io.otared.core.trade

/**
 * Time Integrity monitor (feature 11b): compares the device clock against a
 * trusted server-time answer (HTTP Date / CDN trace). Core only classifies
 * the deviation; it never mutates the device time.
 *
 * v117 rebuild: the /tmp-era backup carried an older Result shape — the
 * surviving app call site (TradingMonitors time guard) and the surviving
 * TradeIntelProTest define the canonical `evaluate` API below, so the file is
 * restored to exactly that contract.
 */
object TimeIntegrity {

    data class Result(val trustedEpochSec: Long, val deviationSec: Long, val acceptable: Boolean)

    /**
     * Acceptable window: 60 s. Test-pinned both ways: a 30 s deviation is
     * acceptable, a 200 s deviation is not; brokers reject orders on clock
     * skew far below the ~90 s TLS validation limit, so 60 s keeps an honest
     * margin on both sides.
     */
    private const val ACCEPTABLE_SEC = 60L

    fun evaluate(deviceEpochSec: Long, trustedEpochSec: Long): Result {
        val deviation = deviceEpochSec - trustedEpochSec
        return Result(trustedEpochSec, deviation, kotlin.math.abs(deviation) <= ACCEPTABLE_SEC)
    }

    /** RFC-1123 HTTP Date parser → epoch SECONDS; null when garbage. */
    fun parseHttpDate(header: String?): Long? = runCatching {
        java.time.ZonedDateTime.parse(header?.trim(), java.time.format.DateTimeFormatter.RFC_1123_DATE_TIME)
            .toInstant().toEpochMilli() / 1000L
    }.getOrNull()
}

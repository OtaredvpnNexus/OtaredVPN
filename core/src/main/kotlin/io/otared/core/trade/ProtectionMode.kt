package io.otared.core.trade

/**
 * Trade Mode protection level: standard | strict_ip | maximum — a mode may
 * only TIGHTEN relative to the previous value.
 *
 * v2.9.19: this type was referenced by TradeModeRepository and
 * TradingMonitors but had never been added to core — the app module could
 * not compile at all. Restored with the documented values.
 */
enum class ProtectionMode {
    STANDARD,
    STRICT_IP,
    MAXIMUM;

    /**
     * Machine-style name for audit detail lines ("mode=standard ipLock=…") —
     * matches the value persisted by TradeModeRepository.setProtectionMode.
     */
    val displayName: String
        get() = when (this) {
            STANDARD -> "standard"
            STRICT_IP -> "strict_ip"
            MAXIMUM -> "maximum"
        }

    companion object {
        /** Case-insensitive parse; anything unknown falls back to STANDARD. */
        fun from(value: String): ProtectionMode =
            entries.firstOrNull { it.name.equals(value.trim(), ignoreCase = true) } ?: STANDARD
    }
}

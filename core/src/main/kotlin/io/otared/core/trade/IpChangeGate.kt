package io.otared.core.trade

/**
 * v2.6.1 — Two-strike gate for exit-IP change decisions (root-cause fix for
 * the blackhole death-loop on cellular devices: a single mismatched probe
 * against a stale baseline used to engage the emergency lock immediately).
 *
 * Rules (honest evidence policy):
 *  - A mismatch must be CONFIRMED by a second consecutive successful
 *    measurement before any protective action fires.
 *  - A matching measurement clears the pending state.
 *  - A failed measurement is inconclusive: it neither confirms nor clears.
 */
class IpChangeGate(private val strikesNeeded: Int = 2) {

    enum class Verdict { CONSISTENT, FIRST_MISMATCH, CONFIRMED_MISMATCH }

    data class Decision(val verdict: Verdict, val engage: Boolean)

    private var strikes = 0

    /**
     * @param mismatch true when a SUCCESSFUL exit-IP fetch differs from the
     *        reference; false when it matches; null when the fetch failed
     *        (inconclusive — the gate holds its previous state).
     */
    fun onMeasurement(mismatch: Boolean?): Decision {
        when (mismatch) {
            null -> return Decision(
                if (strikes > 0) Verdict.FIRST_MISMATCH else Verdict.CONSISTENT,
                engage = false,
            )
            true -> strikes++
            false -> strikes = 0
        }
        return when {
            strikes == 0 -> Decision(Verdict.CONSISTENT, engage = false)
            strikes < strikesNeeded -> Decision(Verdict.FIRST_MISMATCH, engage = false)
            else -> Decision(Verdict.CONFIRMED_MISMATCH, engage = true)
        }
    }

    /** A verified (re)connection re-baselines the reference — the gate resets. */
    fun reset() {
        strikes = 0
    }
}

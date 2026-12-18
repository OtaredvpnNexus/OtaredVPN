package io.otared.core.trade

/**
 * One broker-path probe broken into its real phases (feature 05, v2.7.0):
 * DNS resolution, TCP connect and TLS handshake, each timed separately.
 *
 * v2.9.19: this type was referenced by TradingMonitors but had never been
 * added to core — the app module could not compile at all. Restored with the
 * documented fields.
 *
 * @param dnsMs DNS resolution time, null when it failed (or was skipped)
 * @param tcpMs TCP connect time, null when the connect failed
 * @param tlsMs TLS handshake time, null when the handshake failed — a TCP
 *              success with a TLS failure is still a usable reachability
 *              sample, never reported as a full success
 * @param ok    true when TCP connected (the reachability criterion); TLS
 *              failure alone does not make the sample "lost"
 * @param ts    epoch ms of the probe
 */
data class BrokerPhaseSample(
    val dnsMs: Long?,
    val tcpMs: Long?,
    val tlsMs: Long?,
    val ok: Boolean,
    val ts: Long,
)

package io.otared.vpn.engine

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import io.otared.core.diagnostics.ImportDiagnostics
import java.io.File
import java.net.InetSocketAddress

/**
 * The OpenVPN egress witness — proves ACTUAL internet-through-tunnel without
 * ever delaying the CONNECTED state. v115 promotes CONNECTED on TUN/core
 * evidence alone; this witness runs SEPARATELY in the background (bounded
 * probes: TCP 1.1.1.1:443 through the VPN network's own socketFactory, then
 * an HTTPS exit-IP echo) and records one evidence line per report, so the
 * exported report shows whether real egress existed at that moment.
 *
 * [report] is fire-and-forget: session-end and retry paths run on
 * main/service threads and must never block on network I/O.
 */
object OvpnExitWitness {

    private const val FILE = "ovpn/exit-witness.log"
    private const val MAX_LINES = 60
    private const val PROBE_TIMEOUT_MS = 3_000

    /**
     * Probe egress in the background and record the verdict for [profileId].
     * Never throws, never blocks the caller.
     */
    fun report(context: Context, label: String, profileId: String?) {
        val app = context.applicationContext
        Thread {
            runCatching {
                val tunOk = probeTunnel(app)
                // the exit-IP echo only means something WHILE the TUN is up —
                // on a torn-down session it would report the underlying
                // network's exit and fake a witness pass.
                val ip = if (tunOk) io.otared.vpn.traffic.TrafficAnalyzer.fetchPublicIpv4() else null
                val verdict = "tunnel=${if (tunOk) "up" else "down"} exit=${ip ?: "unreachable"}"
                val line = "${System.currentTimeMillis()} | $label | profile=${profileId ?: "-"} | $verdict"
                appendBounded(app, line)
                EngineLog.step(app, "ovpn: exit witness — $verdict ($label)")
                val passed = tunOk && ip != null
                ImportDiagnostics.record(
                    if (passed) ImportDiagnostics.Severity.INFO else ImportDiagnostics.Severity.WARNING,
                    "EGRESS_WITNESS", "ENGINE", "OpenVPN",
                    if (passed) "egress witness: internet verified through the tunnel (exit $ip)"
                    else "egress witness: no confirmed egress ($verdict)",
                    configId = profileId ?: "",
                )
            }
        }.apply {
            isDaemon = true
            name = "otared-ovpn-exit-witness"
        }.start()
    }

    /**
     * v2.9.1-style bounded probe: TCP 1.1.1.1:443 through the VPN network's
     * own socketFactory — true when the TUN's traffic path exists.
     */
    private fun probeTunnel(context: Context): Boolean = runCatching {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val vpn = cm.allNetworks.firstOrNull { n ->
            cm.getNetworkCapabilities(n)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        } ?: return false
        vpn.socketFactory.createSocket().use { s ->
            s.connect(InetSocketAddress("1.1.1.1", 443), PROBE_TIMEOUT_MS)
            true
        }
    }.getOrDefault(false)

    /** Ring file (filesDir/ovpn/exit-witness.log, [MAX_LINES] cap) — one line per report. */
    @Synchronized
    private fun appendBounded(context: Context, line: String) {
        runCatching {
            val f = File(context.filesDir, FILE)
            f.parentFile?.mkdirs()
            val existing = f.takeIf { it.exists() }?.readLines()?.takeLast(MAX_LINES - 1) ?: emptyList()
            f.writeText((existing + listOf(line)).joinToString("\n") + "\n")
        }
    }
}

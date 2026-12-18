package io.otared.vpn.diagnostics

import io.otared.core.diagnostics.FailureLayer
import io.otared.core.diagnostics.ProbeRecord
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * v131: bounded failure-path probes (≤6 s total budget). They run ONLY after
 * egress verification failed and BEFORE the service stops — while the TUN is
 * still up, so the results reflect the real tunnel path: public DNS through
 * the tunnel and TCP/TLS to the proxy endpoint (routed through the engine).
 * The [io.otared.core.diagnostics.DiagnosisClassifier] turns these into the
 * ranked EN+FA failure layer shown in the alert.
 */
object EgressProbes {

    suspend fun probeAll(server: String, port: Int, tlsExpected: Boolean): List<ProbeRecord> {
        if (server.isBlank() || port <= 0) return emptyList()
        val records = mutableListOf<ProbeRecord>()

        // DNS: a public name through the default (tun-routed) resolver.
        val dnsOk = runCatching {
            withTimeout(1_500) {
                withContext(Dispatchers.IO) {
                    InetAddress.getAllByName("www.gstatic.com").isNotEmpty()
                }
            }
        }.getOrDefault(false)
        records += ProbeRecord(
            FailureLayer.DNS,
            dnsOk,
            if (dnsOk) "www.gstatic.com resolved through the tunnel"
            else "public name did not resolve through the tunnel",
        )

        // TCP to the proxy endpoint — the packet path is TUN → engine → server,
        // so a failure here is genuine end-to-end evidence, not a local guess.
        val tcp: Pair<Boolean, String> = runCatching {
            withTimeout(2_000) {
                withContext(Dispatchers.IO) {
                    Socket().use { s ->
                        s.connect(InetSocketAddress(server, port), 1_800)
                        true to "connected"
                    }
                }
            }
        }.getOrElse { false to detail(it) }
        records += ProbeRecord(FailureLayer.PROXY_TCP, tcp.first, "tcp $server:$port → ${tcp.second}")

        // TLS only when TCP succeeded and the profile expects TLS.
        if (tlsExpected) {
            if (!tcp.first) {
                records += ProbeRecord(FailureLayer.PROXY_TLS, null, "skipped — TCP failed")
            } else {
                val tls: Pair<Boolean, String> = runCatching {
                    withTimeout(2_500) {
                        withContext(Dispatchers.IO) {
                            val f = SSLSocketFactory.getDefault() as SSLSocketFactory
                            (f.createSocket() as SSLSocket).use { s ->
                                s.connect(InetSocketAddress(server, port), 1_800)
                                s.soTimeout = 2_200
                                s.startHandshake()
                                true to "handshake ok"
                            }
                        }
                    }
                }.getOrElse { false to detail(it) }
                records += ProbeRecord(FailureLayer.PROXY_TLS, tls.first, "tls $server:$port → ${tls.second}")
            }
        }
        return records
    }

    /** Class-name-first detail; SocketTimeoutException naturally carries the
     *  "timeout" keyword the classifier keys on for the MTU hint. */
    private fun detail(e: Throwable): String {
        val cls = e.javaClass.simpleName.ifBlank { "IOException" }
        val msg = e.message?.take(50) ?: ""
        return if (msg.isBlank()) cls else "$cls: $msg"
    }
}

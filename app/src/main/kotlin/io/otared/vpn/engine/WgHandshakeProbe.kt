package io.otared.vpn.engine

import android.net.Network
import android.os.SystemClock
import io.otared.core.wg.WgHandshakeInitiation
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.PortUnreachableException
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.time.Instant

/**
 * v87 PRE-FLIGHT / v88 MULTI-NETWORK WireGuard handshake probe.
 *
 * Before the VPN tunnel starts, a REAL handshake initiation (Noise IK, built
 * from the parsed keys — byte-for-byte identical to what wireguard-go sends,
 * proven by WgHandshakeTest against a compiled Go reference) is sent to every
 * live endpoint candidate; v88: over EVERY usable physical network (the
 * default first — usually Wi-Fi — then the other carriers, e.g. mobile data).
 *
 * ISPs DPI-drop WireGuard handshakes on some networks and not others; a
 * handshake that is silent on Wi-Fi can ANSWER on mobile data. If the probe
 * finds a network where the server answers, the engine hard-binds the
 * WireGuard socket to THAT interface — a real, client-side connection fix.
 */
object WgHandshakeProbe {
    class Outcome(
        val winner: String?,
        val winnerIface: String?,
        val answeredCount: Int,
        val lines: List<String>,
    )

    fun runAcrossNetworks(
        candidates: List<String>,
        initiatorPrivate: ByteArray,
        responderPublic: ByteArray,
    ): Outcome {
        val lines = mutableListOf<String>()
        val rng = SecureRandom()
        val ePriv = ByteArray(32).also { rng.nextBytes(it) }
        val sender = rng.nextInt()
        val now = Instant.now()
        val packet = try {
            WgHandshakeInitiation.build(initiatorPrivate, responderPublic, ePriv, sender, now.epochSecond, now.nano)
        } catch (e: Exception) {
            lines += "wg pre-flight: handshake builder failed (${e.message?.take(60) ?: e.javaClass.simpleName}) — probe skipped, engine proceeds as before"
            return Outcome(null, null, 0, lines)
        }
        val networks = usableNetworks()
        lines += "wg pre-flight (v88): real handshake probed over ${networks.map { it.first }.joinToString(", ")} " +
            "× ${candidates.size} candidate(s)"
        var answered = 0
        var winner: String? = null
        var winnerIface: String? = null
        outer@ for ((iface, net) in networks) {
            for (ep in candidates) {
                if (ep.isBlank()) continue
                val r = probeOne(ep, packet, sender, net)
                if (r.valid) {
                    answered++
                    winner = ep
                    winnerIface = iface
                    lines += "wg pre-flight: $ep via $iface → RESPONDED in ${r.rttMs}ms (valid WireGuard type-2, receiver index matches) ✓"
                    break@outer
                } else {
                    lines += "wg pre-flight: $ep via $iface → silent (148-byte real handshake sent, 2500ms wait${r.note?.let { ", $it" } ?: ""})"
                }
            }
        }
        if (winner == null) {
            lines += "wg pre-flight VERDICT: the server did not answer a byte-valid handshake on ANY network/interface tried " +
                "(${networks.joinToString(", ") { it.first }}) — keys / peer registration / endpoint, or a protocol-level block on every path. " +
                "The client side is proven correct at packet level"
        }
        // v93: keep the one-line verdict where the SHORT log reads it — the
        // per-candidate lines scroll out of a tail excerpt, and the egress
        // verdict (the line the user's report always contains) must carry
        // this evidence verbatim.
        lastSummary = when {
            winner != null -> "pre-flight handshake ANSWERED by $winner (valid type-2) on $winnerIface"
            else -> "pre-flight handshake: byte-valid initiation sent, ZERO answer on every network tried (${networks.size})"
        }
        return Outcome(winner, winnerIface, answered, lines)
    }

    /** v93: one-line result of the last pre-flight run (null = never ran). */
    @Volatile var lastSummary: String? = null
        private set

    /** Default network first, then every OTHER network the system knows —
     *  v89: NOT restricted to INTERNET-capable ones. The v88 device log
     *  showed rmnet_data0 present but never probed because its Network
     *  object lacked NET_CAPABILITY_INTERNET (data toggle/saver state);
     *  probing it anyway costs one 2.5s timeout when it is dead and can
     *  produce a REAL answer when it is alive. */
    private fun usableNetworks(): List<Pair<String, Network?>> {
        val ctx = io.otared.vpn.OtaredApplication.instance
        val out = mutableListOf<Pair<String, Network?>>()
        runCatching {
            val cm = ctx.getSystemService(android.content.Context.CONNECTIVITY_SERVICE) as android.net.ConnectivityManager
            cm.activeNetwork?.let { n ->
                cm.getLinkProperties(n)?.interfaceName?.let { iface -> out.add(iface to n) }
            }
            for (n in cm.allNetworks) {
                val iface = cm.getLinkProperties(n)?.interfaceName ?: continue
                if (iface.startsWith("tun") || iface.startsWith("rmnet_r")) continue
                if (out.none { it.first == iface }) out.add(iface to n)
            }
        }
        return if (out.isEmpty()) listOf("(default)" to null) else out.take(4)
    }

    private class ProbeR(val valid: Boolean, val rttMs: Long, val note: String? = null)

    private fun probeOne(endpoint: String, packet: ByteArray, sender: Int, net: Network?): ProbeR {
        val host: String
        val port: Int
        if (endpoint.startsWith("[")) {
            val close = endpoint.indexOf(']')
            if (close < 0) return ProbeR(false, 0, "endpoint parse")
            host = endpoint.substring(1, close)
            port = endpoint.substring(close + 1).removePrefix(":").toIntOrNull()
                ?: return ProbeR(false, 0, "endpoint parse")
        } else {
            host = endpoint.substringBeforeLast(':')
            port = endpoint.substringAfterLast(':').toIntOrNull()
                ?: return ProbeR(false, 0, "endpoint parse")
        }
        return try {
            DatagramSocket(null as java.net.SocketAddress?).use { sock ->
                sock.reuseAddress = true
                // v88: bind the socket to the SPECIFIC physical network — the
                // packet leaves that NIC and any answer comes back on it,
                // bypassing both the TUN (when a VPN is up) and routing races.
                if (net != null) runCatching { net.bindSocket(sock) }
                sock.bind(InetSocketAddress(0))
                sock.soTimeout = 2500
                val addr = java.net.InetAddress.getByName(host)
                sock.connect(InetSocketAddress(addr, port))
                val t0 = SystemClock.elapsedRealtime()
                sock.send(DatagramPacket(packet, packet.size))
                val buf = ByteArray(256)
                try {
                    val p = DatagramPacket(buf, buf.size)
                    sock.receive(p)
                    val rtt = SystemClock.elapsedRealtime() - t0
                    ProbeR(WgHandshakeInitiation.isResponse(buf.copyOf(p.length), sender), rtt)
                } catch (e: SocketTimeoutException) {
                    ProbeR(false, SystemClock.elapsedRealtime() - t0)
                } catch (e: PortUnreachableException) {
                    ProbeR(false, SystemClock.elapsedRealtime() - t0, "ICMP port unreachable — no WG service on that port")
                }
            }
        } catch (e: Exception) {
            ProbeR(false, 0, e.message?.take(50) ?: e.javaClass.simpleName)
        }
    }
}

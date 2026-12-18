package io.otared.vpn.traffic

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import io.otared.vpn.data.HistoryEvent
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.util.Calendar
import java.util.concurrent.Callable
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import kotlin.math.abs
import kotlin.random.Random

/**
 * RECONSTRUCTED v135 — the defining file was lost from the working tree
 * (sandbox recycle); rebuilt from its call sites:
 *  - TradeModeEngine: fetchPublicIpv4/6 (exit-IP verification every 3rd cycle),
 *    underlyingHasGlobalIpv6 (IPv6 containment), underlyingNetwork +
 *    dnsLeakProbeViaNetwork (tunnel-vs-physical DNS differential in the
 *    Security Check)
 *  - OtaredVpnService: fetchPublicIpv4 (exit-IP baseline re-lock after
 *    connect), dnsResolveViaNetwork (egress verification — the result is
 *    parsed as a FLOAT, i.e. elapsed DNS milliseconds, see the v2.9.6/v76
 *    notes there)
 *  - DebugCenter: underlyingNetwork / dnsResolveViaNetwork / fetchPublicIpv4
 *    / fetchPublicIpv6 / underlyingHasGlobalIpv6 (staged diagnostics)
 *  - TrafficScreen: fetchIpInfo (ISP/country rows), dnsLeakProbe (leak card),
 *    latencyProbe / downloadSpeedProbe / uploadSpeedProbe,
 *    QualityResult(lat, dl, ul), DnsProbeResult, usageTotals(history)
 *
 * Every public function is a REAL measurement or an honest null/failure:
 * bounded HTTPS/UDP/DNS probes with strict timeouts, no fabricated values,
 * and nothing ever throws out of this object. The probes dispatch to
 * Dispatchers.IO inside — several callers sit on the main thread (TrafficScreen
 * runs its suspend lambdas there), so no network I/O ever executes on the
 * calling thread.
 */
object TrafficAnalyzer {

    // ---------- reconstructed result shapes (see call sites) ----------

    /** ISP / country evidence for the exit IP — honest nulls when the geo answer is unusable. */
    data class IpInfo(
        val ip: String,
        val isp: String?,
        val country: String?,
        val countryCode: String?,
    )

    /** DNS-leak evidence for ONE path: [viaSystem] = the system resolver path answered; [resolverInfo] = resolvers observed there. */
    data class DnsProbeResult(
        val viaSystem: Boolean,
        val resolverInfo: List<String>,
    )

    /** One latency run — TrafficScreen's QualityCard renders it through QualityResult.summary. */
    data class LatencySummary(
        val avgMs: Double,
        val jitterMs: Double,
        val minMs: Double,
        val maxMs: Double,
        val lossPct: Double,
        val samples: Int,
        val successful: Int,
    ) {
        /** Screen alias (TrafficScreen formats `lossPercent`). */
        val lossPercent: Double get() = lossPct
    }

    /** One quality run: latency aggregate + measured down/up Mbps (null = not measurable, never faked). */
    data class QualityResult(
        val summary: LatencySummary,
        val downloadMbps: Double?,
        val uploadMbps: Double?,
    )

    /** rx+tx byte totals over the recorded connection history (today/month = local calendar boundaries). */
    data class UsageTotals(
        val today: Long,
        val month: Long,
        val allTime: Long,
    )

    // ---------- public-IP / geo echo ----------

    // v139 (user report): 3s/4s timeouts were too tight for slow proxy paths —
    // the traffic rows showed "—" through no fault of the tunnel. 6s is still
    // bounded and fails honest.
    private const val ECHO_TIMEOUT_MS = 6_000
    private const val GEO_TIMEOUT_MS = 6_000
    private const val MAX_ECHO_BODY_BYTES = 64 * 1024
    private const val UA = "OtaredVPN/1.0 (traffic)"

    // Address-family-exclusive endpoints: the answer shape PROVES the egress
    // family (a dual-stack endpoint would answer v4 over a v6-less path via
    // transport fallback and fake an IPv6 leak verdict).
    private val IPV4_ECHOES = listOf("https://api.ipify.org", "https://ipv4.icanhazip.com", "https://checkip.amazonaws.com")
    private val IPV6_ECHOES = listOf("https://ipv6.icanhazip.com", "https://api6.ipify.org")
    private val IPV4_SHAPE = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")
    private val IPV6_SHAPE = Regex("""^[0-9A-Fa-f:]{2,45}$""")

    // v139 (user report): the traffic card once displayed the TUN address
    // (172.19.0.1) as the "public" IPv4. A public-IP echo that answers with a
    // non-routable address is a BROKEN answer, not data — these validators
    // reject reserved ranges so the card can only ever show a global IP or "—".
    /** True only for a globally-routable IPv4 address (no loopback/private/CGNAT/link-local). */
    fun isGlobalV4(ip: String): Boolean {
        if (!IPV4_SHAPE.matches(ip)) return false
        val o = ip.split('.').map { it.toIntOrNull() ?: return false }
        if (o.size != 4 || o.any { it !in 0..255 }) return false
        val (a, b) = listOf(o[0], o[1])
        return when {
            a == 0 || a == 10 || a == 127 -> false                    // this-network, private, loopback
            a == 100 && b in 64..127 -> false                         // CGNAT (RFC 6598) — the TUN range lives here
            a == 169 && b == 254 -> false                             // link-local
            a == 172 && b in 16..31 -> false                          // private
            a == 192 && b == 168 -> false                             // private
            a >= 224 -> false                                         // multicast + reserved
            else -> true
        }
    }

    /** True only for global-unicast IPv6 (no ::1, ULA fc00::/7, link-local fe80::/10). */
    fun isGlobalV6(ip: String): Boolean {
        if (!ip.contains(':') || !IPV6_SHAPE.matches(ip)) return false
        val first = ip.split(":").firstOrNull { it.isNotBlank() }?.lowercase() ?: return false
        if (first.length < 2) return false
        val h = first.toIntOrNull(16) ?: return false
        return when {
            first == "0" || first == "1" -> false                     // unspecified / loopback
            h in 0xfc00..0xfdff -> false                              // ULA (the TUN's fdfe:… lives here)
            h in 0xfe80..0xfebf -> false                              // link-local
            h in 0xff00..0xffff -> false                              // multicast
            else -> h >= 0x0200                                       // global unicast 2000::/3+
        }
    }

    /** Exit IPv4: bounded HTTPS GET to A-only echo endpoints; null when the path has no v4 egress. */
    fun fetchPublicIpv4(): String? = onIo {
        IPV4_ECHOES.firstNotNullOfOrNull { endpoint -> echo(endpoint)?.takeIf { IPV4_SHAPE.matches(it) && isGlobalV4(it) } }
    }

    /** Exit IPv6: bounded HTTPS GET to AAAA-only echo endpoints; null when there is no reachable external v6 path. */
    fun fetchPublicIpv6(): String? = onIo {
        IPV6_ECHOES.firstNotNullOfOrNull { endpoint ->
            echo(endpoint)?.takeIf { it.contains(':') && IPV6_SHAPE.matches(it) && isGlobalV6(it) }
        }
    }

    /** ISP/country for a public IP (ipwho.is → ipapi.co → ip-api.com); honest nulls when unreachable. */
    fun fetchIpInfo(ip: String): IpInfo? {
        if (ip.isBlank()) return null
        // v139: never geo-lookup a reserved address — the result would be
        // garbage presented as data (the exact failure the user reported).
        if (!isGlobalV4(ip) && !isGlobalV6(ip)) return null
        return onIo {
            geoJson("https://ipwho.is/$ip")?.let { j ->
                IpInfo(ip, optClean(j, "isp"), optClean(j, "country"), optClean(j, "country_code"))
            }
                ?: geoJson("https://ipapi.co/$ip/json/")?.let { j ->
                    IpInfo(ip, optClean(j, "org"), optClean(j, "country_name"), optClean(j, "country_code"))
                }
                ?: geoJson("http://ip-api.com/json/$ip?fields=isp,org,country,countryName,countryCode")?.let { j ->
                    IpInfo(ip, optClean(j, "isp") ?: optClean(j, "org"), optClean(j, "countryName") ?: optClean(j, "country"), optClean(j, "countryCode"))
                }
        }
    }

    /** Bounded HTTPS GET — trimmed body or null; never throws. */
    private fun echo(endpoint: String): String? = runCatching {
        val conn = URL(endpoint).openConnection() as HttpURLConnection
        try {
            conn.connectTimeout = ECHO_TIMEOUT_MS
            conn.readTimeout = ECHO_TIMEOUT_MS
            conn.setRequestProperty("User-Agent", UA)
            if (conn.responseCode !in 200..299) return@runCatching null
            String(readBounded(conn.inputStream, MAX_ECHO_BODY_BYTES), Charsets.UTF_8).trim()
        } finally {
            conn.disconnect()
        }
    }.getOrNull()

    /** Bounded HTTPS GET of a small JSON document; null when unreachable or not JSON. */
    private fun geoJson(endpoint: String): JSONObject? = runCatching {
        val conn = URL(endpoint).openConnection() as HttpURLConnection
        try {
            conn.connectTimeout = GEO_TIMEOUT_MS
            conn.readTimeout = GEO_TIMEOUT_MS
            conn.setRequestProperty("User-Agent", UA)
            conn.setRequestProperty("Accept", "application/json")
            if (conn.responseCode !in 200..299) return@runCatching null
            JSONObject(String(readBounded(conn.inputStream, MAX_ECHO_BODY_BYTES), Charsets.UTF_8))
        } finally {
            conn.disconnect()
        }
    }.getOrNull()

    /** Field read that treats "" and a JSON null as "not present". */
    private fun optClean(json: JSONObject, key: String): String? =
        json.optString(key).takeUnless { it.isBlank() || it == "null" }

    /** Hard-capped body read — throws when the response exceeds [cap] (no unbounded download into memory). */
    private fun readBounded(input: InputStream, cap: Int): ByteArray {
        val buffer = ByteArrayOutputStream()
        val chunk = ByteArray(8192)
        var total = 0
        while (true) {
            val read = input.read(chunk)
            if (read < 0) break
            total += read
            if (total > cap) throw IOException("response exceeds ${cap / 1024} KB cap")
            buffer.write(chunk, 0, read)
        }
        return buffer.toByteArray()
    }

    // ---------- underlying (physical) network ----------

    /**
     * The best PHYSICAL (non-VPN) network right now — the network a tunnel
     * rides UNDER. TradeModeEngine probes this path for its tunnel-vs-physical
     * DNS differential; null when no physical network exists.
     */
    fun underlyingNetwork(context: Context): Network? = runCatching {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        physicalNetworks(cm).firstOrNull()
    }.getOrNull()

    /** True when the physical path itself carries a GLOBAL-scope (routable, non-ULA) IPv6 address. */
    fun underlyingHasGlobalIpv6(context: Context): Boolean = runCatching {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        physicalNetworks(cm).any { net -> hasGlobalIpv6(cm.getLinkProperties(net)) }
    }.getOrDefault(false)

    /** Non-VPN networks, best-first (active non-VPN default > validated Wi-Fi/Ethernet > validated Cellular > other). */
    private fun physicalNetworks(cm: ConnectivityManager): List<Network> {
        val activeNonVpn = cm.activeNetwork?.takeIf {
            cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != true
        }
        @Suppress("DEPRECATION")
        return cm.allNetworks
            .filter { net -> cm.getNetworkCapabilities(net)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != true }
            .sortedByDescending { net ->
                val caps = cm.getNetworkCapabilities(net)
                when {
                    caps == null -> -1
                    else -> {
                        var score = 0
                        if (net == activeNonVpn) score += 100
                        if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) score += 40
                        if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) score += 20
                        when {
                            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> score += 15
                            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> score += 12
                            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> score += 8
                        }
                        score
                    }
                }
            }
    }

    /** Global scope = not loopback/link-local/site-local/multicast and NOT unique-local (fc00::/7). */
    private fun hasGlobalIpv6(lp: LinkProperties?): Boolean =
        lp?.linkAddresses?.any { linkAddress ->
            val addr = linkAddress.address
            if (addr !is Inet6Address) {
                false
            } else {
                val first = addr.address.firstOrNull()?.toInt() ?: return@any false
                !addr.isLoopbackAddress && !addr.isLinkLocalAddress && !addr.isSiteLocalAddress &&
                    !addr.isMulticastAddress && !addr.isAnyLocalAddress && (first and 0xFE) != 0xFC
            }
        } == true

    // ---------- DNS path probes ----------

    private const val DNS_PROBE_HOST = "www.gstatic.com"
    private const val DNS_RESOLVE_TIMEOUT_MS = 3_000
    private const val DNS_UDP_TIMEOUT_MS = 2_000

    /**
     * Daemon workers for the bounded DNS probes. The platform resolver can
     * hang far past any coroutine timeout on a not-yet-routed tunnel (the
     * v2.9.6 note in OtaredVpnService) — the watchdog ABANDONS the thread
     * (never joins it) and answers null.
     */
    private val probeExecutor: ExecutorService by lazy {
        Executors.newCachedThreadPool { runnable ->
            Thread(runnable, "otared-traffic-probe").apply { isDaemon = true }
        }
    }

    /**
     * One DNS resolution bound to [network] (system default when null), hard-
     * bounded by the watchdog. Returns the elapsed resolution time in
     * MILLISECONDS AS A STRING — OtaredVpnService's egress verification does
     * result.toFloat() on it — or null when the name did not resolve in time.
     */
    fun dnsResolveViaNetwork(
        context: Context,
        network: Network?,
        host: String,
        timeoutMs: Long = DNS_RESOLVE_TIMEOUT_MS.toLong(),
    ): String? {
        if (host.isBlank()) return null
        return lookupMs(network, host, timeoutMs)
    }

    /** Screen-level DNS-leak probe: the DEFAULT path (the VPN's DNS while connected, carrier DNS otherwise). */
    fun dnsLeakProbe(context: Context): DnsProbeResult = dnsLeakProbeViaNetwork(context, null)

    /**
     * DNS-leak evidence for ONE path — the differential TradeModeEngine's
     * Security Check builds between the tunnel network and the physical
     * (under-the-VPN) network. First a REAL lookup through the path's system
     * resolver ("honours VPN DNS"); on failure a bounded direct UDP/53 query
     * against the resolvers that path's LinkProperties assigns — those that
     * answer are the observed resolvers.
     */
    fun dnsLeakProbeViaNetwork(context: Context, network: Network?): DnsProbeResult = onIo {
        runCatching {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val target = network ?: cm.activeNetwork
                ?: return@onIo DnsProbeResult(viaSystem = false, resolverInfo = emptyList())
            val resolvers = cm.getLinkProperties(target)?.dnsServers.orEmpty()
                .mapNotNull { it.hostAddress?.takeIf { addr -> addr.isNotBlank() } }
            if (lookupMs(target, DNS_PROBE_HOST, DNS_RESOLVE_TIMEOUT_MS.toLong()) != null) {
                // the system resolver path answered — report the resolvers assigned to THIS path
                return@onIo DnsProbeResult(viaSystem = true, resolverInfo = resolvers)
            }
            DnsProbeResult(
                viaSystem = false,
                resolverInfo = resolvers.filter { directDnsAnswered(target, it, DNS_PROBE_HOST) },
            )
        }.getOrDefault(DnsProbeResult(viaSystem = false, resolverInfo = emptyList()))
    }

    /** Watchdog-bounded resolution; never throws, never joins a hung resolver thread. */
    private fun lookupMs(network: Network?, host: String, timeoutMs: Long): String? {
        val future = probeExecutor.submit(Callable { resolveBound(network, host) })
        val started = System.currentTimeMillis()
        return try {
            val resolved = future.get(timeoutMs, TimeUnit.MILLISECONDS)
            if (resolved == null) null
            else (System.currentTimeMillis() - started).coerceAtLeast(1).toString()
        } catch (e: TimeoutException) {
            future.cancel(true)
            null
        } catch (e: Exception) {
            null
        }
    }

    /** Resolution bound to ONE network — the system resolver path of that network only. */
    private fun resolveBound(network: Network?, host: String): InetAddress? = runCatching {
        (if (network != null) network.getAllByName(host) else InetAddress.getAllByName(host)).firstOrNull()
    }.getOrNull()

    /** One bounded direct UDP/53 query over [network]; true when a well-formed NOERROR answer came back. */
    private fun directDnsAnswered(network: Network, resolver: String, host: String): Boolean = runCatching {
        val id = Random.nextInt(0, 65536)
        val query = buildDnsQuery(id, host)
        DatagramSocket().use { socket ->
            network.bindSocket(socket)
            socket.soTimeout = DNS_UDP_TIMEOUT_MS
            socket.send(DatagramPacket(query, query.size, InetAddress.getByName(resolver), 53))
            val buffer = ByteArray(1024)
            val packet = DatagramPacket(buffer, buffer.size)
            socket.receive(packet)
            val data = packet.data
            data.size >= 12 &&
                ((data[0].toInt() and 0xff) == ((id shr 8) and 0xff)) &&
                ((data[1].toInt() and 0xff) == (id and 0xff)) &&
                (data[2].toInt() and 0x80) != 0 && // QR: a response
                (data[3].toInt() and 0x0f) == 0    // RCODE: NOERROR
        }
    }.getOrDefault(false)

    /** Minimal A-record query packet (RD=1, one question) for the direct UDP probe. */
    private fun buildDnsQuery(id: Int, host: String): ByteArray {
        val out = ByteArrayOutputStream()
        fun w16(v: Int) {
            out.write((v shr 8) and 0xff)
            out.write(v and 0xff)
        }
        w16(id)
        w16(0x0100) // flags: RD
        w16(1)
        w16(0)
        w16(0)
        w16(0)
        host.split('.').filter { it.isNotEmpty() }.forEach { label ->
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0)
        w16(1) // QTYPE: A
        w16(1) // QCLASS: IN
        return out.toByteArray()
    }

    // ---------- quality probes ----------

    private const val LATENCY_HOST = "1.1.1.1" // IP literal — no DNS inside the latency measurement
    private const val LATENCY_PORT = 443
    private const val LATENCY_SAMPLES = 4
    private const val LATENCY_CONNECT_TIMEOUT_MS = 2_000

    private val SPEED_ENDPOINTS = listOf(
        "https://speed.cloudflare.com/__down?bytes=10000000",
        "https://proof.ovh.net/files/10Mb.dat",
    )
    private const val UPLOAD_ENDPOINT = "https://speed.cloudflare.com/__up"
    private const val SPEED_CONNECT_TIMEOUT_MS = 5_000
    private const val SPEED_READ_TIMEOUT_MS = 10_000
    private const val SPEED_TIME_CAP_MS = 10_000
    private const val SPEED_MAX_BYTES = 10_000_000
    private const val SPEED_UPLOAD_BYTES = 4_000_000
    private const val SPEED_MIN_BYTES = 64_000

    /** Real TCP-connect latency samples (RTT is the last-mile measure, same source as LiveQualityMonitor). */
    fun latencyProbe(): LatencySummary = onIo {
        val samples = mutableListOf<Double>()
        var attempts = 0
        repeat(LATENCY_SAMPLES) {
            attempts++
            val socket = Socket()
            try {
                val started = System.currentTimeMillis()
                socket.connect(InetSocketAddress(LATENCY_HOST, LATENCY_PORT), LATENCY_CONNECT_TIMEOUT_MS)
                samples += (System.currentTimeMillis() - started).coerceAtLeast(1L).toDouble()
            } catch (_: Exception) {
                // failed attempt only counts into the loss window
            } finally {
                runCatching { socket.close() }
            }
        }
        latencySummary(samples, attempts)
    }

    /** Bounded download measurement over well-known endpoints; Mbps or null (honest "not measurable"). */
    fun downloadSpeedProbe(): Double? = onIo {
        SPEED_ENDPOINTS.firstNotNullOfOrNull { downloadOnce(it) }
    }

    /** Bounded upload measurement (chunked POST of a byte budget, time-capped); Mbps or null. */
    fun uploadSpeedProbe(): Double? = onIo { uploadOnce() }

    private fun latencySummary(samples: List<Double>, attempts: Int): LatencySummary {
        if (samples.isEmpty()) {
            return LatencySummary(
                avgMs = 0.0, jitterMs = 0.0, minMs = 0.0, maxMs = 0.0,
                lossPct = 100.0, samples = attempts, successful = 0,
            )
        }
        return LatencySummary(
            avgMs = samples.average(),
            jitterMs = if (samples.size >= 2) samples.zipWithNext { a, b -> abs(b - a) }.average() else 0.0,
            minMs = samples.minOrNull() ?: 0.0,
            maxMs = samples.maxOrNull() ?: 0.0,
            lossPct = (attempts - samples.size) * 100.0 / attempts.coerceAtLeast(1),
            samples = attempts,
            successful = samples.size,
        )
    }

    private fun downloadOnce(endpoint: String): Double? = runCatching {
        val conn = URL(endpoint).openConnection() as HttpURLConnection
        try {
            conn.connectTimeout = SPEED_CONNECT_TIMEOUT_MS
            conn.readTimeout = SPEED_READ_TIMEOUT_MS
            conn.setRequestProperty("User-Agent", UA)
            conn.setRequestProperty("Accept", "*/*")
            if (conn.responseCode !in 200..299) return@runCatching null
            val started = System.currentTimeMillis()
            var total = 0L
            conn.inputStream.use { input ->
                val chunk = ByteArray(65536)
                while (total < SPEED_MAX_BYTES) {
                    val read = input.read(chunk)
                    if (read < 0) break
                    total += read
                    if (System.currentTimeMillis() - started > SPEED_TIME_CAP_MS) break
                }
            }
            val seconds = (System.currentTimeMillis() - started) / 1000.0
            if (total < SPEED_MIN_BYTES || seconds <= 0.0) null
            else total * 8.0 / seconds / 1_000_000.0
        } finally {
            conn.disconnect()
        }
    }.getOrNull()

    private fun uploadOnce(): Double? = runCatching {
        val conn = URL(UPLOAD_ENDPOINT).openConnection() as HttpURLConnection
        try {
            conn.connectTimeout = SPEED_CONNECT_TIMEOUT_MS
            conn.readTimeout = SPEED_READ_TIMEOUT_MS
            conn.requestMethod = "POST"
            conn.doOutput = true
            conn.setRequestProperty("User-Agent", UA)
            conn.setRequestProperty("Content-Type", "application/octet-stream")
            // chunked streaming: an early time-cap stop is still a valid request
            conn.setChunkedStreamingMode(65536)
            val started = System.currentTimeMillis()
            var written = 0L
            val chunk = ByteArray(65536)
            conn.outputStream.use { out ->
                while (written < SPEED_UPLOAD_BYTES) {
                    out.write(chunk)
                    written += chunk.size
                    if (System.currentTimeMillis() - started > SPEED_TIME_CAP_MS) break
                }
                out.flush()
            }
            val seconds = (System.currentTimeMillis() - started) / 1000.0
            val code = conn.responseCode
            if (code !in 200..299 || written < SPEED_MIN_BYTES || seconds <= 0.0) null
            else written * 8.0 / seconds / 1_000_000.0
        } finally {
            conn.disconnect()
        }
    }.getOrNull()

    // ---------- history totals ----------

    /** rx+tx byte totals from the recorded history: today / this month (local calendar) / everything stored. */
    fun usageTotals(history: List<HistoryEvent>): UsageTotals {
        val cal = Calendar.getInstance()
        cal.set(Calendar.HOUR_OF_DAY, 0)
        cal.set(Calendar.MINUTE, 0)
        cal.set(Calendar.SECOND, 0)
        cal.set(Calendar.MILLISECOND, 0)
        val dayStart = cal.timeInMillis
        cal.set(Calendar.DAY_OF_MONTH, 1)
        val monthStart = cal.timeInMillis
        val today = history.filter { it.at >= dayStart }.sumOf { it.rx + it.tx }
        val month = history.filter { it.at >= monthStart }.sumOf { it.rx + it.tx }
        val allTime = history.sumOf { it.rx + it.tx }
        return UsageTotals(today = today, month = month, allTime = allTime)
    }

    // ---------- dispatch ----------

    /** Runs [block] on Dispatchers.IO — callers may sit on the main thread; the probes themselves never do. */
    private fun <T> onIo(block: () -> T): T =
        runBlocking { withContext(Dispatchers.IO) { block() } }
}

package io.otared.vpn.data

import android.content.Context
import android.net.Network
import io.otared.core.net.ProviderFamily
import io.otared.vpn.traffic.TrafficAnalyzer
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.util.concurrent.Callable
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import kotlin.random.Random

/**
 * RECONSTRUCTED v135 — the defining file was lost from the working tree
 * (sandbox recycle); rebuilt from its call sites:
 *  - ProfileRepository: [resolveBlocking] — the v2.6.3 server-address
 *    injection (the resolved IP goes into the sing-box outbound so the proxy
 *    handshake needs NO DNS; the domain stays in tls.server_name / ws Host
 *    via ServerAddressRewriter)
 *  - OtaredVpnService: [invalidateDnsCache] — the stale-answer guard fired on
 *    EVERY network change (the TTL cache must never pin a dead endpoint IP
 *    across a Wi-Fi↔mobile transition)
 *  - OpenVpnEngine precheck: [cachedGetAllByName] (v114 TTL-cached SYSTEM
 *    leg), [resolveWgCandidates] (v87 system + a live public-DNS A-query)
 *    and [resolveProviderFamilyConcurrent] (v90 the sibling sweep of the
 *    pinned provider family)
 *  - WireGuardEngine endpoint injection: [resolveWgDetailedConcurrent]
 *    (v113 the carrier leg races the two public legs on a bounded pool) and
 *    [isRoutableIpv4] (the "DROPPED poisoned/private" answer filter)
 *
 * DNS GUARD: every leg here resolves on the PHYSICAL (underlying) network or
 * the system resolver of the pre-tunnel moment — never through the tunnel or
 * its in-tunnel DoH path. The whole point of the class is to feed the tunnel
 * BUILD: at that moment no tunnel exists to resolve through, and during a
 * session restart the default resolver would answer from inside the very
 * tunnel being rebuilt. The public legs are direct UDP/53 queries against
 * the two pinned resolvers (1.1.1.1 / 8.8.8.8) bound to the underlying
 * network when one exists, honoring the DNS strategy AFTER NetIntelStore's
 * evidence-based adaptation (AAAA is asked additionally only when the
 * adapted strategy prefers IPv6).
 *
 * Every public function is bounded and never throws: resolution runs on
 * daemon watchdog threads the caller ABANDONS past the budget (never joins —
 * the platform resolver can hang far past any timeout on a filtered network,
 * the TrafficAnalyzer precedent), so a blocked DNS leg costs its own budget
 * and nothing else.
 */
object ServerAddressResolver {

    /** Evidence from the network-change guard: a stale answer may survive ≤120s otherwise. */
    private const val DNS_TTL_MS = 120_000L
    private const val MAX_CACHE_ENTRIES = 64

    /** Budget of one watchdog-bounded system/underlying lookup ([resolveBlocking], [cachedGetAllByName]). */
    private const val RESOLVE_BUDGET_MS = 4_000L

    /** One public-DNS UDP leg — the v113 note budgeted them at 2.5s each ("2×2.5s public queries"). */
    private const val PUBLIC_DNS_BUDGET_MS = 2_500L
    private const val PUBLIC_UDP_SO_TIMEOUT_MS = 2_000L

    /** The "controlled failover evidence only: bounded 2s family sweep" budget. */
    private const val FAMILY_BUDGET_MS = 2_000L

    private const val MAX_DNS_ANSWERS = 32
    private const val MAX_UDP_PACKET_BYTES = 4_096

    private const val DNS_PORT = 53
    private const val TYPE_A = 1
    private const val TYPE_AAAA = 28

    /** The two public resolvers the WG endpoint log names: "public(1.1.1.1/8.8.8.8)". */
    private val PUBLIC_DNS = listOf("1.1.1.1", "8.8.8.8")

    /** Strategies under which IPv6 answers are probed/ordered first (post-adaptation). */
    private val V6_FIRST_STRATEGIES = setOf("prefer_ipv6", "ipv6_only")

    /** Daemon pool for every DNS leg — hung workers are abandoned past their budget, never joined. */
    private val dnsExecutor: ExecutorService by lazy {
        Executors.newCachedThreadPool { runnable ->
            Thread(runnable, "otared-dns-resolve").apply { isDaemon = true }
        }
    }

    // ---------- TTL answer cache (the v114 dedup + the network-change guard) ----------

    private class CachedAnswer(val answers: List<String>, val atMs: Long)

    private val cacheLock = Any()
    private val cache = LinkedHashMap<String, CachedAnswer>()

    private fun cached(host: String): List<String>? = synchronized(cacheLock) {
        val hit = cache[host] ?: return null
        if (System.currentTimeMillis() - hit.atMs > DNS_TTL_MS) {
            cache.remove(host)
            null
        } else hit.answers
    }

    private fun remember(host: String, answers: List<String>) {
        synchronized(cacheLock) {
            cache[host] = CachedAnswer(answers, System.currentTimeMillis())
            while (cache.size > MAX_CACHE_ENTRIES) cache.remove(cache.keys.first())
        }
    }

    /**
     * v115: stale DNS answers must not survive an interface change — the TTL
     * cache could otherwise pin a dead endpoint IP for up to [DNS_TTL_MS]
     * across Wi-Fi↔mobile transitions. Called on every network change.
     */
    fun invalidateDnsCache() {
        synchronized(cacheLock) { cache.clear() }
    }

    // ---------- public resolvers ----------

    /**
     * The SYSTEM resolver leg, TTL-cached (v114): OpenVpnEngine's precheck and
     * [resolveWgCandidates] used to look the same host up twice within one
     * connect. Bounded, never throws; an unresolvable host is an empty list.
     */
    fun cachedGetAllByName(host: String): List<String> {
        val name = host.trim()
        if (name.isEmpty()) return emptyList()
        ipLiteral(name)?.let { return listOf(it) }
        cached(name)?.let { return it }
        val answers = boundedCall<List<String>>(RESOLVE_BUDGET_MS) { systemAnswers(name) }.orEmpty()
        if (answers.isNotEmpty()) remember(name, answers)
        return answers
    }

    /**
     * v87 candidate set for the precheck: the SYSTEM resolver AND a live
     * public-DNS A-query raced within [timeoutMs] — providers round-robin a
     * service over several nodes and the profile's own record can be the dead
     * one while a sibling still speaks the protocol. Public legs are direct
     * UDP/53 queries to 1.1.1.1/8.8.8.8 bound to the underlying network.
     * Deduped, IPv4 first; an empty list (never an exception) on a blocked
     * resolver.
     */
    fun resolveWgCandidates(context: Context, host: String, timeoutMs: Int = 3000): List<String> {
        val name = host.trim()
        if (name.isEmpty()) return emptyList()
        ipLiteral(name)?.let { return listOf(it) }
        val deadline = System.currentTimeMillis() + timeoutMs.coerceIn(500, 10_000)
        val system = dnsExecutor.submit(Callable { systemAnswers(name) })
        val public = PUBLIC_DNS.map { server ->
            dnsExecutor.submit(Callable { publicDnsAnswers(context, server, name) })
        }
        val merged = ArrayList<String>()
        merged += awaitFutures(listOf(system), deadline)
        merged += awaitFutures(public, deadline)
        runCatching { system.cancel(true) }
        return merged.dedupOrdered(v6First = false)
    }

    /**
     * v113 WireGuard endpoint race: the three DNS legs run CONCURRENTLY on a
     * bounded pool (the serial predecessor could burn ~8s before the tunnel
     * build even started: blocked system resolver + 2×2.5s public queries).
     * Returns (carrier, public): the carrier leg is the PHYSICAL network's
     * own resolver, the public legs are the pinned 1.1.1.1/8.8.8.8 queries —
     * the caller compares the two to surface DNS divergence (poisoning
     * signature) and drops non-routable answers with [isRoutableIpv4].
     */
    fun resolveWgDetailedConcurrent(context: Context, host: String): Pair<List<String>, List<String>> {
        val name = host.trim()
        if (name.isEmpty()) return emptyList<String>() to emptyList()
        ipLiteral(name)?.let { return listOf(it) to listOf(it) }
        val carrier = dnsExecutor.submit(Callable { carrierAnswers(context, name) })
        val public = PUBLIC_DNS.map { server ->
            dnsExecutor.submit(Callable { publicDnsAnswers(context, server, name) })
        }
        val carrierOut = runCatching { carrier.get(RESOLVE_BUDGET_MS, TimeUnit.MILLISECONDS) }
            .getOrDefault(emptyList())
        val publicOut = awaitFutures(public, System.currentTimeMillis() + RESOLVE_BUDGET_MS)
        runCatching { carrier.cancel(true) }
        return carrierOut.dedupOrdered(v6First = false) to publicOut.dedupOrdered(v6First = false)
    }

    /**
     * v90 sibling sweep: the pinned provider family (ProviderFamily,
     * s1dl..s7dl) resolved CONCURRENTLY — the profile's own node can TCP-hang
     * from the phone while a sibling answers on the same ports from outside.
     * Returns (host, ip) pairs in family order, only for hosts that actually
     * resolved (the first routable IPv4 answer wins). A host outside the
     * provider family has NO siblings — an empty list (honest: no
     * cross-provider failover). Bounded by [FAMILY_BUDGET_MS]; never throws.
     */
    fun resolveProviderFamilyConcurrent(host: String): List<Pair<String, String>> {
        val name = host.trim().lowercase()
        val familyHosts = ProviderFamily.hosts()
        val inFamily = familyHosts.any { it == name } || name.endsWith(".${ProviderFamily.SUFFIX}")
        if (!inFamily) return emptyList()
        val futures = familyHosts.map { h -> h to dnsExecutor.submit(Callable { systemAnswers(h) }) }
        val deadline = System.currentTimeMillis() + FAMILY_BUDGET_MS
        val out = ArrayList<Pair<String, String>>(familyHosts.size)
        for ((h, f) in futures) {
            val ips = awaitFutures(listOf(f), deadline)
            val chosen = ips.firstOrNull { isRoutableIpv4(it) } ?: ips.firstOrNull()
            if (chosen != null) out.add(h to chosen)
        }
        return out
    }

    /**
     * The config-builder resolver (v2.6.3): resolve [host] on the UNDERLYING
     * (non-VPN) network so the resolved IP lands in the config and
     * establishing the proxy needs NO DNS. The physical binding matters
     * during a session restart, when the default resolver may still be the
     * dying tunnel's. IPv4 answers first (IPv6 first under an IPv6-preferring
     * adapted strategy). Null when nothing resolved within the budget —
     * never throws.
     */
    fun resolveBlocking(context: Context, host: String): List<String>? {
        val name = host.trim()
        if (name.isEmpty()) return null
        ipLiteral(name)?.let { return listOf(it) }
        cached(name)?.let { return it }
        val v6First = adaptedStrategy() in V6_FIRST_STRATEGIES
        val answers = boundedCall<List<String>>(RESOLVE_BUDGET_MS) {
            val network = underlying(context)
            val resolved = if (network != null) {
                runCatching { network.getAllByName(name).mapNotNull { it.hostAddress } }
                    .getOrDefault(emptyList())
            } else systemAnswers(name)
            resolved
        }.orEmpty()
        if (answers.isEmpty()) return null
        val ordered = answers.dedupOrdered(v6First)
        remember(name, ordered)
        return ordered
    }

    // ---------- the poisoned/private answer filter ----------

    /**
     * The "DROPPED poisoned/private" filter (WireGuardEngine endpoint
     * injection). True ONLY for a strictly-parsed public IPv4 address:
     * unspecified (0.0.0.0), loopback (127/8), link-local (169.254/16),
     * site-local (the RFC1918 private ranges), multicast/limited broadcast,
     * carrier-grade NAT (100.64/10) and the reserved 240/4 block are NOT
     * public endpoints — a DNS answer pointing there is a hijack signature
     * on the networks this app serves. Leading-zero octets are rejected too
     * (octal parsing is a classic spoofing surprise).
     */
    fun isRoutableIpv4(ip: String): Boolean {
        if (!strictIpv4(ip)) return false
        val addr = runCatching { InetAddress.getByName(ip) as? Inet4Address }.getOrNull() ?: return false
        if (addr.isAnyLocalAddress || addr.isLoopbackAddress || addr.isLinkLocalAddress ||
            addr.isSiteLocalAddress || addr.isMulticastAddress
        ) return false
        val o = ip.split('.').map { it.toInt() }
        if (o[0] == 100 && o[1] in 64..127) return false // RFC 6598 shared address space
        if (o[0] >= 240) return false // reserved 240/4, incl. the limited broadcast 255.255.255.255
        return true
    }

    // ---------- helpers ----------

    /**
     * Watchdog-bounded call: the worker is ABANDONED past the budget (never
     * joined — a hung resolver thread dies quietly as a daemon). Any failure
     * (timeout, worker exception) becomes null; callers never see a throw.
     */
    private fun <T> boundedCall(budgetMs: Long, block: Callable<T>): T? = try {
        dnsExecutor.submit(block).get(budgetMs, TimeUnit.MILLISECONDS)
    } catch (e: ExecutionException) {
        null
    } catch (e: TimeoutException) {
        null
    } catch (e: InterruptedException) {
        Thread.currentThread().interrupt()
        null
    }

    /** Collects finished futures up to [deadlineMs]; an abandoned leg contributes nothing. */
    private fun awaitFutures(futures: List<java.util.concurrent.Future<List<String>>>, deadlineMs: Long): List<String> {
        val out = ArrayList<String>()
        for (f in futures) {
            val left = deadlineMs - System.currentTimeMillis()
            if (left <= 0) break
            try {
                out += f.get(left, TimeUnit.MILLISECONDS)
            } catch (e: ExecutionException) {
                // one failed leg never poisons the others
            } catch (e: TimeoutException) {
                // past the deadline — stop waiting on the remaining legs
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                break
            }
        }
        return out
    }

    /** Plain system-resolver lookup (the "system"/carrier leg), raw answers, any family. */
    private fun systemAnswers(host: String): List<String> = runCatching {
        InetAddress.getAllByName(host).mapNotNull { it.hostAddress?.takeIf { a -> a.isNotBlank() } }
    }.getOrDefault(emptyList())

    /**
     * The CARRIER leg of the detailed race: the system resolver of the
     * PHYSICAL network (never the tunnel's) — the "physical-network resolve"
     * the WG log line names.
     */
    private fun carrierAnswers(context: Context, host: String): List<String> {
        val network = underlying(context) ?: return systemAnswers(host)
        return runCatching {
            network.getAllByName(host).mapNotNull { it.hostAddress?.takeIf { a -> a.isNotBlank() } }
        }.getOrDefault(emptyList())
    }

    /**
     * One public resolver: A is always asked, AAAA additionally when the
     * adapted DNS strategy prefers IPv6; the first type that ANSWERS decides.
     */
    private fun publicDnsAnswers(context: Context, server: String, host: String): List<String> {
        val v6First = adaptedStrategy() in V6_FIRST_STRATEGIES
        val types = if (v6First) listOf(TYPE_AAAA, TYPE_A) else listOf(TYPE_A, TYPE_AAAA)
        for (type in types) {
            val answers = boundedCall<List<String>>(PUBLIC_DNS_BUDGET_MS) {
                dnsQueryUdp(context, server, host, type)
            }.orEmpty()
            if (answers.isNotEmpty()) return answers
        }
        return emptyList()
    }

    /**
     * Minimal DNS wire exchange: one query packet, one answer read, bounded
     * parse. Runs INSIDE a watchdog worker; failures surface as an empty
     * list. The socket is bound to the underlying network when one exists —
     * the public answer must ride the physical path, never the tunnel.
     */
    private fun dnsQueryUdp(context: Context, server: String, host: String, qtype: Int): List<String> {
        val serverAddr = runCatching { InetAddress.getByName(server) }.getOrNull() ?: return emptyList()
        val query = buildQuery(host, qtype) ?: return emptyList()
        val socket = runCatching { DatagramSocket() }.getOrNull() ?: return emptyList()
        return try {
            underlying(context)?.bindSocket(socket)
            socket.soTimeout = PUBLIC_UDP_SO_TIMEOUT_MS.toInt()
            socket.connect(InetSocketAddress(serverAddr, DNS_PORT))
            socket.send(DatagramPacket(query, query.size))
            val buf = ByteArray(MAX_UDP_PACKET_BYTES)
            val packet = DatagramPacket(buf, buf.size)
            socket.receive(packet)
            val id = ((query[0].toInt() and 0xFF) shl 8) or (query[1].toInt() and 0xFF)
            parseAnswers(buf, packet.length, id, qtype)
        } catch (e: SocketTimeoutException) {
            emptyList()
        } catch (e: Exception) {
            emptyList()
        } finally {
            runCatching { socket.close() }
        }
    }

    /** 12-byte header + one question; RD set, random ID. Null on an unencodable name. */
    private fun buildQuery(host: String, qtype: Int): ByteArray? {
        val ascii = runCatching { java.net.IDN.toASCII(host.trim().trimEnd('.')) }
            .getOrDefault(host.trim())
        if (ascii.isEmpty() || ascii.length > 253) return null
        val labels = ascii.split('.')
        if (labels.any { it.isEmpty() || it.length > 63 }) return null
        val out = ByteArrayOutputStream(512)
        writeU16(out, Random.nextInt(0, 65536))
        out.write(0x01); out.write(0x00) // flags: RD=1
        out.write(0x00); out.write(0x01) // QDCOUNT = 1
        repeat(6) { out.write(0x00) }    // ANCOUNT/NSCOUNT/ARCOUNT = 0
        for (label in labels) {
            val raw = label.toByteArray(Charsets.US_ASCII)
            out.write(raw.size)
            out.write(raw, 0, raw.size)
        }
        out.write(0x00) // root label
        writeU16(out, qtype)
        writeU16(out, 1) // IN
        return out.toByteArray()
    }

    /** Bounded DNS response parse: collects the A/AAAA rdata; CNAME chains are skipped. */
    private fun parseAnswers(buf: ByteArray, len: Int, id: Int, qtype: Int): List<String> {
        if (len < 12) return emptyList()
        val replyId = ((buf[0].toInt() and 0xFF) shl 8) or (buf[1].toInt() and 0xFF)
        val flags = ((buf[2].toInt() and 0xFF) shl 8) or (buf[3].toInt() and 0xFF)
        if (replyId != id) return emptyList()
        if (flags and 0x8000 == 0) return emptyList() // QR: must be a response
        if (flags and 0x000F != 0) return emptyList() // non-zero RCODE
        val anCount = ((buf[6].toInt() and 0xFF) shl 8) or (buf[7].toInt() and 0xFF)
        var pos = skipName(buf, 12, len) ?: return emptyList() // skip the question's name
        pos += 4 // QTYPE/QCLASS
        if (pos > len) return emptyList()
        val answers = ArrayList<String>()
        var n = 0
        while (n < anCount && n < MAX_DNS_ANSWERS) {
            n++
            pos = skipName(buf, pos, len) ?: break
            if (pos + 10 > len) break
            val type = ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
            val rdLen = ((buf[pos + 8].toInt() and 0xFF) shl 8) or (buf[pos + 9].toInt() and 0xFF)
            val rdStart = pos + 10
            if (rdStart + rdLen > len) break
            when (type) {
                TYPE_A -> if (qtype == TYPE_A && rdLen == 4) {
                    answers.add("${u8(buf, rdStart)}.${u8(buf, rdStart + 1)}.${u8(buf, rdStart + 2)}.${u8(buf, rdStart + 3)}")
                }
                TYPE_AAAA -> if (qtype == TYPE_AAAA && rdLen == 16) {
                    runCatching {
                        InetAddress.getByAddress(buf.copyOfRange(rdStart, rdStart + 16)).hostAddress
                    }.getOrNull()?.let { answers.add(it) }
                }
            }
            pos = rdStart + rdLen
        }
        return answers
    }

    /** Skips one (possibly compressed) name; returns the offset AFTER it, null when malformed. */
    private fun skipName(buf: ByteArray, start: Int, len: Int): Int? {
        var pos = start
        var next = -1
        var jumps = 0
        while (true) {
            if (pos >= len) return null
            val b = buf[pos].toInt() and 0xFF
            if (b == 0) return if (next >= 0) next else pos + 1
            if (b and 0xC0 == 0xC0) {
                if (pos + 1 >= len || ++jumps > 16) return null
                if (next < 0) next = pos + 2
                pos = ((b and 0x3F) shl 8) or (buf[pos + 1].toInt() and 0xFF)
                continue
            }
            if (b and 0xC0 != 0) return null // 0x40/0x80 label types never occur in normal replies
            pos += 1 + b
        }
    }

    /** Strict dotted-quad check: 4 decimal octets 0-255, no leading zeros. */
    private fun strictIpv4(host: String): Boolean {
        val parts = host.split('.')
        if (parts.size != 4) return false
        return parts.all { p ->
            p.length in 1..3 && p.all { c -> c in '0'..'9' } &&
                (p == "0" || p[0] != '0') && p.toInt() <= 255
        }
    }

    /**
     * The host AS an IP literal, or null. A dotted-quad is validated strictly
     * by [strictIpv4]; a colon-bearing host is parsed as IPv6 — neither form
     * can ever trigger a DNS lookup.
     */
    private fun ipLiteral(host: String): String? {
        if (strictIpv4(host)) return host
        if (host.contains(':')) {
            val v6 = runCatching { InetAddress.getByName(host) }.getOrNull()
            if (v6 is Inet6Address) return v6.hostAddress ?: host
        }
        return null
    }

    /** Dedup + family split: IPv4 first (or IPv6 first under a v6-preferring strategy). */
    private fun List<String>.dedupOrdered(v6First: Boolean): List<String> {
        val v4 = ArrayList<String>()
        val v6 = ArrayList<String>()
        val seen = HashSet<String>()
        for (a in this) {
            if (a.isBlank() || !seen.add(a)) continue
            if (a.contains(':')) v6.add(a) else v4.add(a)
        }
        return if (v6First) v6 + v4 else v4 + v6
    }

    /**
     * The user's DNS strategy AFTER NetIntelStore's evidence-based adaptation
     * — the single decision point; a v6-broken network downgrades
     * prefer_ipv6 before it reaches this class.
     */
    private fun adaptedStrategy(): String = runCatching {
        NetIntelStore.adaptedStrategy(SettingsRepository.dnsStrategy)
    }.getOrDefault("prefer_ipv4")

    /** The best PHYSICAL (non-VPN) network right now, null when none exists. */
    private fun underlying(context: Context): Network? = TrafficAnalyzer.underlyingNetwork(context)

    private fun u8(buf: ByteArray, i: Int): Int = buf[i].toInt() and 0xFF

    private fun writeU16(out: ByteArrayOutputStream, v: Int) {
        out.write((v shr 8) and 0xFF)
        out.write(v and 0xFF)
    }
}

package io.otared.vpn.data

import android.content.Context
import android.net.ConnectivityManager
import android.telephony.TelephonyManager
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File
import java.net.Inet6Address

/**
 * What the app has LEARNED about the current network: class (cellular/wifi/
 * ethernet), carrier, IPv6 capability of the underlay and of the tunnel, and
 * rolling DNS latency stats. Feeds the adaptive DNS strategy (IPv6 blackhole
 * avoidance). Recovered from the release DEX (v1.1.1-153).
 */
@Serializable
data class NetIntelState(
    val netClass: String = "unknown",
    val carrierName: String = "",
    val carrierMcc: String = "",
    val underlayingHasIpv6: Boolean? = null,
    val tunnelV6Ok: Boolean? = null,
    val v6Samples: Int = 0,
    val v6Failures: Int = 0,
    val lastDnsMs: Int? = null,
    val dnsSamples: Int = 0,
    val dnsMsSum: Long = 0L,
    val updatedAt: Long = 0L,
)

object NetIntelStore {
    private const val FILE_NAME = "netintel.json"

    private val ALLOWED_STRATEGIES = setOf("prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only")
    private val json = Json { isLenient = true; ignoreUnknownKeys = true }

    private var state = NetIntelState()
    private var storeFile: File? = null

    /**
     * Keeps a user strategy but demotes `prefer_ipv6` to `prefer_ipv4` when
     * the underlay has no IPv6 AND the tunnel never saw a working v6 egress.
     */
    fun adaptedStrategy(strategyRaw: String): String {
        var strategy = strategyRaw.trim().ifBlank { "prefer_ipv4" }
        if (ALLOWED_STRATEGIES.contains(strategy)) {
            val tunnelV6Dead = state.tunnelV6Ok == false
            val underlayV6Dead = state.underlayingHasIpv6 == false
            if ((tunnelV6Dead || underlayV6Dead) && strategy == "prefer_ipv6") {
                strategy = "prefer_ipv4"
            }
        }
        return strategy
    }

    fun load(context: Context) {
        val dir = File(context.filesDir, "data").apply { mkdirs() }
        storeFile = File(dir, FILE_NAME)
        state = if (storeFile!!.exists()) {
            runCatching {
                json.decodeFromString(NetIntelState.serializer(), storeFile!!.readText())
            }.getOrDefault(NetIntelState())
        } else {
            NetIntelState()
        }
    }

    fun record(v6: Boolean?, dnsMs: Int?) {
        synchronized(this) {
            if (v6 == null && dnsMs == null) return
            var next = state.copy(updatedAt = System.currentTimeMillis())
            if (v6 != null) {
                next = next.copy(
                    tunnelV6Ok = v6,
                    v6Samples = next.v6Samples + 1,
                    v6Failures = if (v6) 0 else next.v6Failures + 1,
                )
            }
            if (dnsMs != null && dnsMs >= 0) {
                next = next.copy(
                    lastDnsMs = dnsMs,
                    dnsSamples = next.dnsSamples + 1,
                    dnsMsSum = next.dnsMsSum + dnsMs,
                )
            }
            state = next
            if (storeFile != null) flush()
        }
    }

    fun refresh(context: Context) {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val network = cm.activeNetwork ?: return
        val caps = cm.getNetworkCapabilities(network) ?: return
        val netClass = when {
            caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
            else -> "unknown"
        }
        val lp = cm.getLinkProperties(network)
        val hasV6: Boolean? = lp?.linkAddresses?.let { addresses ->
            if (addresses.isEmpty()) false else addresses.any { it.address is Inet6Address }
        }
        var carrierName = ""
        var mcc = ""
        if (netClass == "cellular") {
            val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager
            carrierName = runCatching { tm.networkOperatorName }.getOrNull()?.trim().orEmpty()
            val op = runCatching { tm.networkOperator }.getOrNull()
            mcc = if (op != null && op.length >= 3) op.take(3) else ""
        }
        synchronized(this) {
            state = state.copy(
                netClass = netClass,
                carrierName = carrierName.take(64),
                carrierMcc = mcc,
                underlayingHasIpv6 = hasV6,
                updatedAt = System.currentTimeMillis(),
            )
            if (storeFile != null) flush()
        }
    }

    fun reset() {
        synchronized(this) {
            state = NetIntelState()
            storeFile?.delete()
        }
    }

    private fun flush() {
        synchronized(this) {
            val file = storeFile ?: return
            val tmp = File(file.parentFile, file.name + ".tmp")
            tmp.writeText(json.encodeToString(NetIntelState.serializer(), state))
            if (!tmp.renameTo(file)) {
                tmp.copyTo(file, overwrite = true)
                tmp.delete()
            }
        }
    }
}

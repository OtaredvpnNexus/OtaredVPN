package io.otared.vpn.data

import android.content.Context
import io.otared.core.parser.WireguardConfParser
import io.otared.vpn.engine.BoxCommandClient
import io.otared.vpn.engine.EngineController
import io.otared.vpn.engine.OpenVpnEngine
import io.otared.vpn.engine.OvpnState
import io.otared.vpn.R
import io.otared.vpn.engine.ServiceStatus
import io.otared.vpn.engine.WgState
import io.otared.vpn.engine.WireGuardEngine

/**
 * Single read-only façade the UI uses for "which engine is live right now"
 * and its byte counters. Kept in the data layer so every tab (Home, Traffic,
 * OpenVPN, WireGuard) reads the SAME source of truth instead of asking each
 * engine separately — the per-tab state can lag behind the service.
 * Recovered from the release DEX (v1.1.1-153).
 */
object EngineRef {

    data class ActiveEngine(
        val engine: String,
        val protocol: String,
        val configName: String,
        val tunnelIp: String?,
        val connected: Boolean,
    )

    fun active(): ActiveEngine? {
        if (WireGuardEngine.state.value == WgState.CONNECTED) {
            val tunnel = WireGuardEngine.activeTunnelId.value?.let { WgTunnelRepository.get(it) }
            val name = tunnel?.name ?: "—"
            val ip = tunnel?.let {
                runCatching { WireguardConfParser.summarize(it.configText).addresses.first() }.getOrNull()
            }
            return ActiveEngine("WIREGUARD", "WireGuard", name, ip, true)
        }
        if (OpenVpnEngine.state.value == OvpnState.CONNECTED) {
            val name = OpenVpnEngine.activeProfile?.name ?: "—"
            return ActiveEngine("OPENVPN", "OpenVPN", name, null, true)
        }
        if (EngineController.serviceStatus.value == ServiceStatus.STARTED) {
            val profile = ProfileRepository.selectedProfile()
            val protocol = profile?.serverConfig?.type?.displayName ?: "sing-box"
            val name = profile?.displayName ?: "—"
            return ActiveEngine("SINGBOX", protocol, name, null, true)
        }
        return null
    }

    fun currentRx(): Long = when (active()?.engine) {
        "SINGBOX" -> BoxCommandClient.shared().traffic.value.downlinkTotal
        "OPENVPN" -> OpenVpnEngine.stats.value.rxBytes
        "WIREGUARD" -> WireGuardEngine.stats.value.rxBytes
        else -> 0L
    }

    fun currentTx(): Long = when (active()?.engine) {
        "SINGBOX" -> BoxCommandClient.shared().traffic.value.uplinkTotal
        "OPENVPN" -> OpenVpnEngine.stats.value.txBytes
        "WIREGUARD" -> WireGuardEngine.stats.value.txBytes
        else -> 0L
    }

    fun dnsServers(active: ActiveEngine?): List<String> {
        val wgDns = WireGuardEngine.activeTunnelId.value
            ?.let { WgTunnelRepository.get(it) }
            ?.let { runCatching { WireguardConfParser.summarize(it.configText).dns }.getOrNull() }
            ?: emptyList()
        val ovpnDns = OpenVpnEngine.activeProfile?.configText
            ?.let { text ->
                Regex("(?i)dhcp-option\\s+DNS\\s+(\\d{1,3}(?:\\.\\d{1,3}){3})")
                    .findAll(text)
                    .map { it.groupValues[1] }
                    .toList()
                    .takeIf { it.isNotEmpty() }
            }
            ?: emptyList()
        return wgDns + ovpnDns
    }

    fun phaseLabel(context: Context): String =
        if (WireGuardEngine.state.value != WgState.CONNECTED &&
            OpenVpnEngine.state.value != OvpnState.CONNECTED &&
            EngineController.serviceStatus.value != ServiceStatus.STARTED
        ) {
            context.getString(R.string.status_stopped)
        } else {
            context.getString(R.string.status_started)
        }

    fun sessionDurationMs(): Long {
        val ms = when (active()?.engine) {
            "SINGBOX" -> EngineController.connectedAt
            "OPENVPN" -> OpenVpnEngine.stats.value.connectedAt
            "WIREGUARD" -> WireGuardEngine.stats.value.connectedAt
            else -> 0L
        }
        if (ms <= 0L) return 0L
        return ((System.nanoTime() / 1_000_000L) - ms).coerceAtLeast(0L)
    }
}

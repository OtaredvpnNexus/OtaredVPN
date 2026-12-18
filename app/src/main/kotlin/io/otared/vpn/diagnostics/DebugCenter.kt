package io.otared.vpn.diagnostics

import android.content.Context
import android.net.ConnectivityManager
import io.otared.core.diagnostics.DiagFinding
import io.otared.core.diagnostics.DiagStage
import io.otared.core.diagnostics.DiagStep
import io.otared.core.diagnostics.FailureLayer
import io.otared.core.diagnostics.ImportDiagnostics
import io.otared.core.diagnostics.ProbeRecord
import io.otared.core.model.ServerConfig
import io.otared.core.parser.OpenVpnConfParser
import io.otared.core.parser.WireguardConfParser
import io.otared.vpn.data.OvpnRepository
import io.otared.vpn.data.ProfileRepository
import io.otared.vpn.data.WgTunnelRepository
import io.otared.vpn.engine.ServiceStatus
import io.otared.vpn.support.SupportCenter
import io.otared.vpn.support.SupportRedactor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * "Re-test / Validate configuration" tooling for the Debug Center: re-runs
 * the real parsers over every stored configuration and records PASS/FAIL
 * diagnostics. No configuration is modified by validation.
 */
object DebugCenter {

    // ===== v132: REAL connection diagnostics (staged, cancellable, bounded) =====
    // The pipeline the Debug Center UI runs: engine/network/TUN state, DNS,
    // IPv4/IPv6 egress, proxy-endpoint TCP/TLS (via v131 EgressProbes) and an
    // end-to-end HTTP egress check, classified by the v131 DiagnosisClassifier.
    // Every finding is rendered EN+FA; the final text is passed through
    // SupportRedactor. Server addresses, UUIDs and keys NEVER enter the report:
    // endpoint details are recorded without the host, IPs are masked.

    /**
     * Runs the full staged diagnostics. Returns the REDACTED EN+FA report
     * text. Bounded by the pipeline per-stage timeout (9 s) + network probe
     * budgets; cancellable between stages via [isCancelled].
     */
    suspend fun runConnectionDiagnostics(
        context: Context,
        onStage: (DiagStage, Int, Int) -> Unit = { _, _, _ -> },
        isCancelled: () -> Boolean = { false },
    ): String {
        val status = io.otared.vpn.engine.EngineController.uiStatus.value
        val connected = status == ServiceStatus.STARTED
        val tun = runCatching { io.otared.vpn.traffic.TrafficAnalyzer.underlyingNetwork(context) }.getOrNull()
        val engineId = when {
            io.otared.vpn.engine.ConnectionCoordinator.wireGuardOwnsTun() -> "WireGuard (dedicated engine)"
            io.otared.vpn.engine.ConnectionCoordinator.openVpnOwnsSession() -> "OpenVPN (separate process)"
            // v142 OT: the user-visible engine name is OT; the internal id
            // stays in the same field for technical correlation (and the
            // truth token below keeps the greppable sing-box carrier).
            status == ServiceStatus.STARTED || status == ServiceStatus.VERIFYING ->
                "${io.otared.vpn.engine.UiStatusMapper.coreEngineDisplayName("SINGBOX")} (shared service · internal sing-box)"
            else -> "none — VPN disconnected"
        }
        val cfg = ProfileRepository.selectedProfile()?.serverConfig
        // v133: engine identity → catalog key, plus passive health evidence.
        val catalogKey = when {
            engineId.startsWith("WireGuard") -> io.otared.core.engine.EngineCatalog.WIREGUARD
            engineId.startsWith("OpenVPN") -> io.otared.core.engine.EngineCatalog.OPENVPN
            status == ServiceStatus.STARTED || status == ServiceStatus.VERIFYING ->
                io.otared.core.engine.EngineCatalog.SINGBOX
            else -> null
        }
        val catalogEntry = catalogKey?.let { io.otared.core.engine.EngineCatalog.byId(it) }
        val healthLine = catalogKey?.let { key ->
            io.otared.core.engine.EngineHealthMonitor.report().firstOrNull { it.startsWith(key) }
        }

        val steps = buildList {
            add(DiagStep(DiagStage.APP_INFO) {
                DiagFinding(DiagStage.APP_INFO, true,
                    SupportCenter.metadataLine(context) + " · " + io.otared.core.engine.EngineCatalog.summaryLine())
            })
            add(DiagStep(DiagStage.VPN_STATE) {
                DiagFinding(
                    DiagStage.VPN_STATE,
                    if (connected) true else null,
                    "service status: $status — session timer ${if (io.otared.vpn.engine.EngineController.connectedAt > 0) "running" else "idle"}",
                )
            })
            add(DiagStep(DiagStage.ENGINE) {
                // v133: engine identity + catalog classification + health evidence.
                val runtime = catalogKey?.let { io.otared.core.engine.EngineCatalog.runtimeAvailability(it) }
                val detail = buildString {
                    append(engineId)
                    catalogEntry?.let { append(" · catalog: ${it.availability}") }
                    append(" · registry-available: ${runtime ?: "n/a"}")
                    if (healthLine != null) append(" · health: $healthLine")
                    else append(" · health: no events recorded")
                    // v134: vendored core process evidence (Aether/Psiphon chain)
                    append(" · core: ${io.otared.vpn.engine.CoreProcessHost.lastCoreReport}")
                    // v141 ENGINE TRUTH (locked prompt §5): selected vs the
                    // engine that REALLY carries the traffic — one greppable
                    // token, unit-pinned by UiStatusMapperCoreTruthTest.
                    runCatching {
                        val sel = io.otared.vpn.data.SettingsRepository.coreEngine
                        val resolved = if (sel == io.otared.core.engine.CoreProcessSpec.ENGINE_AUTO) {
                            io.otared.vpn.data.SettingsRepository.cachedBestCore ?: "SINGBOX"
                        } else sel
                        append(
                            " · ${io.otared.vpn.engine.UiStatusMapper.coreEngineTruth(
                                sel, resolved, io.otared.vpn.engine.CoreProcessHost.fallbackActive,
                            )}",
                        )
                    }
                    // v135: the session must never be misread as "selected core active"
                    if (io.otared.vpn.engine.CoreProcessHost.fallbackActive) {
                        append(" · FALLBACK: the selected core did NOT start — this session is on the DIRECT sing-box path")
                    }
                }
                DiagFinding(DiagStage.ENGINE, if (connected) true else null, detail)
            })
            add(DiagStep(DiagStage.NETWORK) {
                val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
                val caps = cm.activeNetwork?.let { cm.getNetworkCapabilities(it) }
                val type = when {
                    caps == null -> "none"
                    caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
                    caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
                    caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
                    else -> "other"
                }
                DiagFinding(
                    DiagStage.NETWORK,
                    if (caps != null) true else false,
                    "active network: $type" + (caps?.let {
                        " · validated=${it.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED)}"
                    } ?: ""),
                )
            })
            add(DiagStep(DiagStage.TUN) {
                DiagFinding(
                    DiagStage.TUN,
                    if (connected) tun != null else null,
                    if (tun != null) "TUN interface present — probes route through the tunnel"
                    else "no TUN — probes run on the physical network",
                )
            })
            add(DiagStep(DiagStage.DNS) {
                val r = withContext(Dispatchers.IO) {
                    runCatching { io.otared.vpn.traffic.TrafficAnalyzer.dnsResolveViaNetwork(context, tun, "www.gstatic.com") }.getOrNull()
                }
                DiagFinding(
                    DiagStage.DNS, r != null,
                    if (r != null) "www.gstatic.com resolved → ${maskIp(r)}"
                    else "public name did not resolve" + if (tun != null) " through the tunnel" else " on the physical network",
                )
            })
            add(DiagStep(DiagStage.IPV4) {
                val ip = withContext(Dispatchers.IO) {
                    runCatching { io.otared.vpn.traffic.TrafficAnalyzer.fetchPublicIpv4() }.getOrNull()
                }
                DiagFinding(DiagStage.IPV4, ip != null, if (ip != null) "public IPv4 egress: ${maskIp(ip)}" else "no public IPv4 egress")
            })
            add(DiagStep(DiagStage.IPV6) {
                val ok = withContext(Dispatchers.IO) {
                    runCatching { io.otared.vpn.traffic.TrafficAnalyzer.fetchPublicIpv6() != null }.getOrDefault(false) ||
                        runCatching { io.otared.vpn.traffic.TrafficAnalyzer.underlyingHasGlobalIpv6(context) }.getOrDefault(false)
                }
                DiagFinding(DiagStage.IPV6, ok, if (ok) "IPv6 egress present" else "no usable IPv6 — IPv4-only path (AAAA sites may stall)")
            })
            add(DiagStep(DiagStage.ENDPOINT) {
                // v131 probes, WITHOUT the server address in the report detail.
                if (cfg == null || cfg.server.isBlank() || cfg.port <= 0) {
                    DiagFinding(DiagStage.ENDPOINT, null, "no profile selected — endpoint skipped")
                } else {
                    val records = io.otared.vpn.diagnostics.EgressProbes.probeAll(
                        cfg.server, cfg.port,
                        tlsExpected = cfg.stream.security != io.otared.core.model.Security.NONE,
                    )
                    endpointRecords = records
                    val tcp = records.firstOrNull { it.layer == FailureLayer.PROXY_TCP }
                    val tls = records.firstOrNull { it.layer == FailureLayer.PROXY_TLS }
                    val mark = { r: ProbeRecord? -> when (r?.ok) { true -> "ok"; false -> "FAILED (${r.detail.substringBefore("→").trim()})"; null -> "skipped" } }
                    DiagFinding(
                        DiagStage.ENDPOINT,
                        if (tcp?.ok == false) false else if (tls?.ok == false) false else if (tcp?.ok == true) true else null,
                        "endpoint :${cfg.port} — TCP ${mark(tcp)} · TLS ${mark(tls)} (host not shown)",
                    )
                }
            })
            add(DiagStep(DiagStage.EGRESS) {
                val (ok, detail) = httpEgressCheck()
                DiagFinding(DiagStage.EGRESS, ok, detail)
            })
        }

        val pipeline = io.otared.core.diagnostics.ConnectionDiagnostics(steps, perStageTimeoutMs = 9_000)
        val report = pipeline.run(onStage, isCancelled)

        // Classification: reuse the v131 classifier over the SAME evidence.
        val dns = report.findings.firstOrNull { it.stage == DiagStage.DNS }
        val endpoint = report.findings.firstOrNull { it.stage == DiagStage.ENDPOINT }
        val egress = report.findings.firstOrNull { it.stage == DiagStage.EGRESS }
        val healthy = egress?.ok == true && dns?.ok == true
        val probes = buildList {
            if (connected) {
                add(ProbeRecord(FailureLayer.ENGINE_STARTUP, true, "engine running"))
                add(ProbeRecord(FailureLayer.TUN_NETWORK, tun != null, if (tun != null) "TUN up" else "TUN absent"))
            }
            dns?.let { add(ProbeRecord(FailureLayer.DNS, it.ok, it.detail)) }
            endpointRecords.firstOrNull { it.layer == FailureLayer.PROXY_TCP }?.let { add(it) }
            endpointRecords.firstOrNull { it.layer == FailureLayer.PROXY_TLS }?.let { add(it) }
        }
        val diagnosis = if (!healthy && probes.isNotEmpty()) {
            io.otared.core.diagnostics.DiagnosisClassifier.classify(probes)
        } else null

        val text = report.copy(
            diagnosis = diagnosis,
            vpnConnected = connected,
        ).toText()
        return SupportRedactor.mask(text)
    }

    /** Endpoint probe records from the last run — classifier input. */
    private var endpointRecords: List<ProbeRecord> = emptyList()

    /** End-to-end egress check: generate_204 over the current default network. */
    private suspend fun httpEgressCheck(): Pair<Boolean, String> = withContext(Dispatchers.IO) {
        runCatching {
            val conn = java.net.URL("https://www.gstatic.com/generate_204").openConnection()
                as java.net.HttpURLConnection
            conn.connectTimeout = 4_000
            conn.readTimeout = 4_000
            conn.setRequestProperty("User-Agent", "OtaredVPN-diagnostics")
            val code = conn.responseCode
            conn.disconnect()
            (code == 204) to "generate_204 → HTTP $code" + if (code == 204) " (egress works)" else ""
        }.getOrElse { false to "egress check error: ${it.javaClass.simpleName}" }
    }

    /** Mask the last half of an IPv4 / the middle of an IPv6 or hostname. */
    private fun maskIp(value: String): String {
        val v = value.trim()
        return if (v.contains('.')) {
            val p = v.split('.')
            if (p.size == 4) "${p[0]}.${p[1]}.x.x" else v
        } else if (v.contains(':')) {
            val p = v.split(':')
            p.take(2).joinToString(":") + ":…" 
        } else v
    }

    /** Validates all stores; returns a short human-readable summary. */
    fun validateAllStores(): String {
        var pass = 0
        val failures = mutableListOf<String>()

        WgTunnelRepository.tunnels.value.forEach { t ->
            val ok = runCatching { WireguardConfParser.parse(t.configText) }.isSuccess
            if (ok) pass++ else failures += "WireGuard '${t.name}'"
            ImportDiagnostics.record(
                if (ok) ImportDiagnostics.Severity.INFO else ImportDiagnostics.Severity.ERROR,
                "VALIDATE", "RETEST", "WireGuard",
                if (ok) "stored tunnel parses OK" else "stored tunnel FAILED to parse",
                configId = t.id.toString(),
            )
        }
        OvpnRepository.profiles.value.forEach { p ->
            val ok = runCatching { OpenVpnConfParser.parse(p.configText) }.isSuccess
            if (ok) pass++ else failures += "OpenVPN '${p.name}'"
            ImportDiagnostics.record(
                if (ok) ImportDiagnostics.Severity.INFO else ImportDiagnostics.Severity.ERROR,
                "VALIDATE", "RETEST", "OpenVPN",
                if (ok) "stored profile parses OK" else "stored profile FAILED to parse",
                configId = p.id.toString(),
            )
        }
        ProfileRepository.store.value.profiles.forEach { pr ->
            val ok = validateServerConfig(pr.serverConfig)
            if (ok) pass++ else failures += "${pr.serverConfig.type.displayName} '${pr.displayName}'"
            ImportDiagnostics.record(
                if (ok) ImportDiagnostics.Severity.INFO else ImportDiagnostics.Severity.ERROR,
                "VALIDATE", "RETEST", pr.serverConfig.type.displayName,
                if (ok) "stored profile passes re-test" else "stored profile FAILED re-test",
                configId = pr.id.toString(),
            )
        }
        return if (failures.isEmpty()) "PASS: $pass configurations valid"
        else "FAIL: $pass valid — problems: ${failures.joinToString()}"
    }

    /** Structural validation of a stored server config (no network I/O). */
    private fun validateServerConfig(cfg: ServerConfig): Boolean {
        if (cfg.server.isBlank()) return false
        if (cfg.port !in 1..65535) return false
        val proxy = cfg.proxy ?: return false
        return when (proxy) {
            is io.otared.core.model.ProxyConfig.Vless -> proxy.uuid.isNotBlank()
            is io.otared.core.model.ProxyConfig.Vmess -> proxy.uuid.isNotBlank()
            is io.otared.core.model.ProxyConfig.Trojan -> proxy.password.isNotBlank()
            is io.otared.core.model.ProxyConfig.Shadowsocks -> proxy.password.isNotBlank() && proxy.method.isNotBlank()
            is io.otared.core.model.ProxyConfig.Hysteria2 -> proxy.password.isNotBlank()
            is io.otared.core.model.ProxyConfig.Tuic -> proxy.uuid.isNotBlank()
            is io.otared.core.model.ProxyConfig.Wireguard -> proxy.privateKey.isNotBlank() && proxy.peerPublicKey.isNotBlank()
            is io.otared.core.model.ProxyConfig.Socks -> true
            is io.otared.core.model.ProxyConfig.Http -> true
            else -> true
        }
    }
}

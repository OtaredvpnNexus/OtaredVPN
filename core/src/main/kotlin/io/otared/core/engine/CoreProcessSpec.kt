package io.otared.core.engine

/**
 * v134 — CORE PROCESS SPEC: the pure, testable process recipe for the
 * vendored Aether/Psiphon cores, mirroring the Otared Multi-Engine reference
 * implementation (Otared Multi-Core AetherCoreManager.kt, the Android
 * sibling of the Otared Core desktop fork the user supplied).
 *
 * Otared Multi-Engine's method (verified in its source):
 *  - the cores ship as lib*.so files so the APK installer extracts them
 *    with execute permission into nativeLibraryDir, and ProcessBuilder
 *    execs them from there;
 *  - the Aether core opens its own SOCKS listener (`--bind`, default
 *    127.0.0.1:1819) and, for a Psiphon profile, starts the pinned
 *    psiphon-tunnel-core client itself, pointed at by the AETHER_PSIPHON_BIN
 *    environment variable (`--psiphon-only` + `--psiphon-bind` 1821);
 *  - the shipped Psiphon server list (assets/psiphon_servers.dat) is handed
 *    over via `--psiphon-server-entries <file>`;
 *  - the app supplies HOME (a writable work dir) and TMPDIR.
 *
 * This class builds that command. It starts nothing — the app-side
 * CoreProcessHost owns the real Process, so every argument and environment
 * variable here is unit-testable on the JVM.
 */
object CoreProcessSpec {

    const val AETHER_BINARY = "libaether.so"
    const val PSIPHON_BINARY = "libpsiphon-tunnel-core.so"
    const val AETHER_BIND_PORT = 1819
    const val TOR_BIND_PORT = 1820
    const val PSIPHON_BIND_PORT = 1821

    /**
     * Linux-built Go child binaries (libpsiphon-tunnel-core.so) need Android's
     * CA cert directories via SSL_CERT_DIR and fallback DNS servers via AETHER_PSIPHON_CONFIG.
     */
    const val SSL_CERT_DIR_ENV = "SSL_CERT_DIR"
    const val SSL_CERT_DIR_VALUE = "/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts"
    const val PSIPHON_CONFIG_ENV = "AETHER_PSIPHON_CONFIG"
    const val PSIPHON_OVERLAY_JSON = """{"DNSResolverAlternateServers": ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"]}"""
    /** Otared Multi-Engine commit 5d008fa default MASQUE SNI (supported by bundled libaether.so --masque-sni). */
    const val AETHER_DEFAULT_MASQUE_SNI = "www.chess.com"

    /**
     * v137 — CORE EGRESS (the device-proven loop fix): the core is a CHILD
     * process — VpnService.protect() cannot reach its sockets, so once the
     * TUN is up every direct dial it makes (MASQUE/WARP, the Psiphon client's
     * own traffic) is routed INTO the tunnel and back to the core's own SOCKS
     * listener: a routing loop. The code136 device log showed exactly that —
     * both core sessions (gen=7, gen=8) timed out every egress probe while
     * the core itself was up and healthy.
     *
     * Otared Multi-Engine's proven answer (AetherCoreManager/AetherCore.through): the core
     * dials out through `--upstream socks5://127.0.0.1:<secondary>` — a
     * SECONDARY socks inbound the in-app engine serves, three ports above the
     * core's own (1819 + 3 = 1822). The in-app engine dials its direct
     * outbound through VpnService.protect, so the core's traffic escapes the
     * VPN the protected way and the loop is structurally impossible.
     */
    const val BIND_ADDRESS = "127.0.0.1"
    const val CORE_EGRESS_PORT = AETHER_BIND_PORT + 3
    const val CORE_EGRESS_ENDPOINT = "$BIND_ADDRESS:$CORE_EGRESS_PORT"
    const val UPSTREAM_FLAG = "--upstream"

    /** Core engine ids as used by the settings and the coordinator. */
    const val ENGINE_SINGBOX = "SINGBOX"
    const val ENGINE_V2FLY = "V2FLY"
    const val ENGINE_AETHER = "AETHER"
    const val ENGINE_PSIPHON = "PSIPHON"
    const val ENGINE_TOR = "TOR"
    const val ENGINE_AUTO = "AUTO"

    /**
     * v138 — the core's tunnel-READY word in its output (Otared Multi-Engine
     * AetherCoreManager.psiphonReady pattern: the word is the authoritative
     * signal; the listener alone can bind-and-stay-silent before it). The
     * app-side readiness gate waits for this line OR a SOCKS5 greeting.
     */
    const val CORE_READY_WORD = "psiphon is ready"

    /**
     * v138 — the core's words that name a live upstream DIAL in its output.
     * Aether logs its upstream attempts as "aether::upstream" /
     * "dialling out through the socks5 proxy"; seeing one proves the child
     * reached its dial stage (the v137 wiring is working).
     */
    const val CORE_UPSTREAM_WORD = "upstream"

    data class Spec(
        val binaryName: String,
        val arguments: List<String>,
        val environment: Map<String, String>,
        val bindEndpoint: String,
    )

    /**
     * The Aether core command for [engine] (AETHER = plain exit tunnel,
     * PSIPHON = the core's Psiphon-only mode). [entriesPath] is the absolute
     * path of the shipped Psiphon server list (assets/psiphon_servers.dat
     * copied into app storage). [upstreamEndpoint] (v137, non-null in real
     * sessions) adds `--upstream socks5://<endpoint>` — the core then dials
     * its own tunnel through the app's PROTECTED secondary inbound instead of
     * into the TUN (see [CORE_EGRESS_PORT]). Unknown engines are rejected —
     * the caller falls back to the direct sing-box path.
     */
    fun forEngine(
        engine: String,
        workDir: String,
        cacheDir: String,
        psiphonBinPath: String?,
        psiphonDir: String,
        entriesPath: String?,
        upstreamEndpoint: String? = null,
    ): Spec? {
        if (engine != ENGINE_AETHER && engine != ENGINE_PSIPHON) return null
        val bind = "$BIND_ADDRESS:$AETHER_BIND_PORT"
        val args = mutableListOf("--bind", bind)
        if (engine == ENGINE_PSIPHON) {
            args += listOf("--psiphon-only", "--psiphon-bind", "$BIND_ADDRESS:$PSIPHON_BIND_PORT")
            entriesPath?.let { args += listOf("--psiphon-server-entries", it) }
        }
        if (upstreamEndpoint != null) {
            args += listOf(UPSTREAM_FLAG, "socks5://$upstreamEndpoint")
        }
        val env = mutableMapOf(
            "HOME" to workDir,
            "TMPDIR" to cacheDir,
        )
        if (engine == ENGINE_PSIPHON) {
            psiphonBinPath?.let { env["AETHER_PSIPHON_BIN"] = it }
            env["AETHER_PSIPHON_DIR"] = psiphonDir
        }
        return Spec(AETHER_BINARY, args, env, bind)
    }

    /**
     * v135: the shipped Psiphon server list is passed to the core only when
     * the copied file REALLY exists (pure, JVM-tested — mirrors Otared Multi-Engine's
     * entriesFile-or-drop behavior).
     */
    fun resolveEntriesPath(path: String?, exists: Boolean): String? =
        if (path != null && exists) path else null

    /**
     * v141 ENGINE-REPAIR VALIDATION (the locked prompt §2/§4: validate the
     * real input for the SELECTED engine, fail loudly, never convert
     * silently): pure, JVM-tested pre-flight for a core candidate. Before
     * this check a PSIPHON selection with the psiphon binary absent built a
     * --psiphon-only spec WITHOUT AETHER_PSIPHON_BIN — the core could never
     * start Psiphon, and the session burned the full 30s ready budget before
     * failing with a vague timeout. Now the precise reason fails FAST and is
     * reported verbatim in the engine log / diagnostics.
     *
     * @return null when the candidate may proceed, or the precise blocker.
     */
    /**
     * Enhanced recipe for Aether, Psiphon, or Tor (--tor-only) using ONLY CLI flags
     * verified inside the bundled libaether.so binary.
     */
    fun forAetherOrTransport(
        engine: String,
        workDir: String,
        cacheDir: String,
        psiphonBinPath: String?,
        psiphonDir: String,
        entriesPath: String?,
        psiphonOverlayPath: String? = null,
        masqueSni: String? = AETHER_DEFAULT_MASQUE_SNI,
        psiphonRegion: String? = null,
        upstreamEndpoint: String? = null,
    ): Spec? {
        if (engine != ENGINE_AETHER && engine != ENGINE_PSIPHON && engine != ENGINE_TOR) return null
        val bind = "$BIND_ADDRESS:$AETHER_BIND_PORT"
        val args = mutableListOf("--bind", bind)
        when (engine) {
            ENGINE_AETHER -> {
                val sni = masqueSni?.trim()?.takeIf { it.isNotEmpty() && !it.startsWith("-") }
                if (sni != null) args += listOf("--masque-sni", sni)
                args += "--quick-reconnect"
            }
            ENGINE_PSIPHON -> {
                args += listOf("--psiphon-only", "--psiphon-bind", "$BIND_ADDRESS:$PSIPHON_BIND_PORT")
                entriesPath?.let { args += listOf("--psiphon-server-entries", it) }
                val region = psiphonRegion?.trim()?.uppercase()?.takeIf { it.matches(Regex("[A-Z]{2}")) }
                if (region != null) args += listOf("--psiphon-region", region)
            }
            ENGINE_TOR -> {
                args += listOf("--tor-only", "--tor-bind", "$BIND_ADDRESS:$TOR_BIND_PORT")
            }
        }
        if (upstreamEndpoint != null) {
            args += listOf(UPSTREAM_FLAG, "socks5://$upstreamEndpoint")
        }
        val env = mutableMapOf(
            "HOME" to workDir,
            "TMPDIR" to cacheDir,
            SSL_CERT_DIR_ENV to SSL_CERT_DIR_VALUE,
        )
        if (engine == ENGINE_PSIPHON) {
            psiphonBinPath?.let { env["AETHER_PSIPHON_BIN"] = it }
            env["AETHER_PSIPHON_DIR"] = psiphonDir
            psiphonOverlayPath?.let { env[PSIPHON_CONFIG_ENV] = it }
        }
        return Spec(AETHER_BINARY, args, env, bind)
    }

    fun validate(engine: String, aetherOk: Boolean, psiphonOk: Boolean): String? = when {
        engine == ENGINE_TOR ->
            if (!aetherOk) "core binary missing: libaether.so (required to host embedded Arti Tor)" else null
        engine != ENGINE_AETHER && engine != ENGINE_PSIPHON ->
            "unknown core engine: $engine (no core spec exists — the direct sing-box path is the only valid outcome)"
        !aetherOk ->
            "core binary missing: libaether.so (must be EXTRACTED into nativeLibraryDir — useLegacyPackaging=true)"
        engine == ENGINE_PSIPHON && !psiphonOk ->
            "psiphon binary missing: libpsiphon-tunnel-core.so (must be EXTRACTED into nativeLibraryDir — useLegacyPackaging=true)"
        else -> null
    }
}

/**
 * v134 — SMART ENGINE SELECTION POLICY: picks the core that measured best,
 * with stickiness (no flapping between equally-good cores) and honest
 * failure handling. Pure policy — the app-side prober feeds it measured
 * round-trip times through each core's local SOCKS listener.
 */
object SmartEngineSelector {

    enum class Selection { SINGBOX, AETHER, PSIPHON }

    data class Probe(
        val engine: Selection,
        /** Measured RTT in ms, or null when the core failed to answer. */
        val rttMs: Int?,
        val error: String? = null,
    )

    data class Policy(
        /** A running choice keeps the crown unless a rival beats it by this much. */
        val stickinessBonusMs: Int = 150,
        /** A core that failed its probe is penalized for the next window. */
        val failurePenaltyMs: Int = 4_000,
    )

    /** Ranking value — lower wins; null means unusable. */
    internal fun score(probe: Probe, previous: Selection?, policy: Policy): Int? {
        val rtt = probe.rttMs ?: return null
        var s = rtt
        if (probe.engine == previous) s -= policy.stickinessBonusMs
        if (probe.error != null) s += policy.failurePenaltyMs
        return if (s < 0) 0 else s
    }

    /**
     * Chooses the best core from [probes]. The previous choice wins ties
     * (sticky), failed cores lose to any answering core, and when EVERY
     * probe failed the stable direct sing-box path is kept — the VPN never
     * downgrades to a worse state because the probe data was bad.
     */
    fun choose(
        probes: List<Probe>,
        previous: Selection? = null,
        policy: Policy = Policy(),
    ): Pair<Selection, String> {
        val ranked = probes.mapNotNull { p ->
            score(p, previous, policy)?.let { p to it }
        }.sortedBy { it.second }
        val best = ranked.firstOrNull()
        return if (best == null) {
            Selection.SINGBOX to "no core answered — direct sing-box path kept"
        } else {
            val (p, s) = best
            p.engine to "selected by measurement: rtt=${p.rttMs}ms score=$s" +
                (p.error?.let { " (last: $it)" } ?: "")
        }
    }
}

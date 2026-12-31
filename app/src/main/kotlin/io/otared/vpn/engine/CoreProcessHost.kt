package io.otared.vpn.engine

import android.content.Context
import io.otared.core.engine.CoreProcessSpec
import io.otared.core.engine.EngineHealthMonitor
import io.otared.vpn.OtaredApplication
import io.otared.vpn.data.SettingsRepository
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket

/**
 * v134 — CORE PROCESS HOST: owns the real Aether/Psiphon core processes,
 * started exactly the way the Otared Multi-Engine reference implementation does it
 * (exec of the lib*.so core from nativeLibraryDir, HOME/TMPDIR environment,
 * bounded warm-up wait on the local SOCKS port).
 *
 * Contract with the rest of the app (zero interference with the main
 * engine):
 *  - [start] is called by ConnectionCoordinator BEFORE the shared sing-box
 *    service starts; on success [activeEndpoint] is non-null and
 *    ProfileRepository.buildSingBoxConfigFor routes ALL traffic through the
 *    core's local SOCKS listener (a socks outbound tagged "proxy") instead
 *    of the direct vless outbound — the TUN, egress verification, reconnect
 *    and kill-switch machinery stay untouched;
 *  - any failure here is reported and returns false → the coordinator logs
 *    it and the connect proceeds on the direct sing-box path (fallback, not
 *    a fake success);
 *  - [stopAll] runs after the service stop — bounded destroy, no orphan.
 */
object CoreProcessHost {

    @Volatile
    var activeEndpoint: String? = null
        private set

    @Volatile
    var lastCoreReport: String = "no core process started"
        private set

    // v135: honest fallback state — TRUE means the user selected a core engine
    // but the session is actually running on the direct sing-box path. Surfaced
    // by DebugCenter so CONNECTED can never be misread as "the selected core".
    @Volatile
    var fallbackActive: Boolean = false
        private set

    // v137 deferred spawn: the core must launch only AFTER the sing-box
    // inbounds are live — its --upstream dial target (the core-egress inbound)
    // has to exist first, and the TUN must already be protected, otherwise the
    // child process's own traffic enters the TUN and loops. The coordinator
    // PREPARES the session (endpoint reserved, old core stopped); the service
    // LAUNCHES the core right after its inbounds are listening.
    @Volatile
    var pendingEngine: String? = null
        private set

    @Volatile
    var lastPreparedEngine: String? = null
        private set

    private var pendingSpec: CoreProcessSpec.Spec? = null

    fun markFallback(active: Boolean) {
        fallbackActive = active
    }

    private var process: Process? = null
    private var generation = 0L

    /** v149: public read-only view for generation-scoped stops (stopMain). */
    val liveGeneration: Long get() = generation

    /** v150: single-flight guard for the AUTO measurement — two overlapping
     *  measurements raced each other's probes (the code149 exit=143 kill). */
    private val measurementInFlight = java.util.concurrent.atomic.AtomicBoolean(false)

    fun binaryDir(context: Context): String = context.applicationInfo.nativeLibraryDir

    fun aetherBinary(context: Context): File = File(binaryDir(context), CoreProcessSpec.AETHER_BINARY)

    fun psiphonBinary(context: Context): File = File(binaryDir(context), CoreProcessSpec.PSIPHON_BINARY)

    fun xrayBinary(context: Context): File = File(binaryDir(context), "libxray.so")

    /**
     * Starts bundled Xray-core v26.12.22 (libxray.so) on a free loopback SOCKS5 port
     * for profiles requiring Xray-only transports (such as xhttp/splithttp).
     * Leaves standard sing-box, OpenVPN, and WireGuard paths completely untouched.
     */
    fun startXrayForConfig(
        context: Context,
        config: io.otared.core.model.ServerConfig,
    ): Boolean {
        stopAll()
        val bin = xrayBinary(context)
        if (!bin.exists()) {
            lastCoreReport = "libxray.so not bundled in nativeLibraryDir"
            EngineLog.step(context, "xray: $lastCoreReport")
            return false
        }
        return runCatching {
            val port = java.net.ServerSocket(0).use { it.localPort }
            val json = io.otared.core.builder.XrayConfigBuilder.buildForLocalSocks(
                config = config,
                socksPort = port,
                remoteDns = SettingsRepository.remoteDns,
                directDns = SettingsRepository.directDns,
                blockQuic = SettingsRepository.blockQuic,
            )
            val dir = File(context.filesDir, "xray").apply { mkdirs() }
            val cfgFile = File(dir, "xray_runtime.json")
            cfgFile.writeText(json, Charsets.UTF_8)
            val proc = ProcessBuilder(bin.absolutePath, "run", "-c", cfgFile.absolutePath)
                .directory(dir)
                .redirectErrorStream(true)
                .start()
            process = proc
            generation += 1
            activeEndpoint = "127.0.0.1:$port"
            fallbackActive = false
            lastCoreReport = "Xray-core v26.12.22 running on 127.0.0.1:$port"
            EngineLog.step(context, "xray: $lastCoreReport")
            // Wait briefly for loopback SOCKS listener to bind
            var ready = false
            val deadline = System.currentTimeMillis() + 2_500L
            while (System.currentTimeMillis() < deadline && proc.isAlive) {
                try {
                    Socket().use { s -> s.connect(InetSocketAddress("127.0.0.1", port), 150) }
                    ready = true
                    break
                } catch (_: Exception) {
                    Thread.sleep(80)
                }
            }
            if (!ready || !proc.isAlive) {
                stopAll()
                lastCoreReport = "Xray-core failed to bind local SOCKS listener"
                EngineLog.step(context, "xray: $lastCoreReport")
                false
            } else {
                true
            }
        }.getOrElse { ex ->
            stopAll()
            lastCoreReport = "Xray-core start error: ${ex.message}"
            EngineLog.step(context, "xray: $lastCoreReport")
            false
        }
    }

    /** v2.2.0 production policy: Aether/Psiphon binaries are not bundled. */
    fun binariesPresent(context: Context): Pair<Boolean, Boolean> = false to false

    /** Lightweight availability check for Engine Management UI — never fakes a live tunnel. */
    fun testEngineAvailability(context: Context, engineId: io.otared.core.engine.EngineId): Pair<Boolean, String> {
        return when (engineId) {
            io.otared.core.engine.EngineId.SINGBOX -> true to "libbox.aar loaded & ready (sing-box 1.14.x)"
            io.otared.core.engine.EngineId.OPENVPN -> true to "OpenVPN3 :openvpn service available"
            io.otared.core.engine.EngineId.WIREGUARD -> true to "WireGuard engine available (sing-box endpoint)"
            io.otared.core.engine.EngineId.V2FLY,
            io.otared.core.engine.EngineId.AETHER,
            io.otared.core.engine.EngineId.PSIPHON,
            io.otared.core.engine.EngineId.TOR ->
                false to "This engine is under development and will be added to OtaredVPN in future updates."
        }
    }

    /**
     * v137 — PREPARE the core session WITHOUT spawning: stops any old core,
     * copies the shipped Psiphon list, validates the binary and RESERVES the
     * endpoint (so ProfileRepository.buildSingBoxConfigFor can wire the
     * socks outbound AND the core-egress secondary inbound while building).
     * The actual spawn happens in [launchPending] — after the sing-box
     * inbounds are live. Returns false on prep failure (fallback to direct).
     */
    fun prepare(engine: String, context: Context): Boolean {
        stopAll()
        lastCoreReport = "engine $engine is disabled (coming soon in future OtaredVPN updates)"
        EngineLog.step(context, "core: REFUSED — $lastCoreReport")
        return false
    }

    /**
     * v138 — SPAWN the prepared core (service side, called once the sing-box
     * inbounds are live). The child process dials out through the PROTECTED
     * core-egress inbound — the routing loop is structurally impossible.
     *
     * Readiness gate (Otared Multi-Engine awaitReady: `wordSeen && answersSocks`): the
     * core's own READY word in its output OR a real SOCKS5 greeting. The
     * code137 device log proved the greeting alone can time out while the
     * core is mid-provisioning (MASQUE enrollment answered AFTER the 20s
     * gate), so the word is the authoritative early signal; the greeting
     * stays as the data-plane proof.
     *
     * The wait is ABORT-aware: every poll checks (a) the child still runs —
     * a kill/replace during the wait (the code137 engine-switch storm saw
     * exit=143 unnoticed inside the stale 20s window) aborts immediately —
     * and (b) this object still owns the CURRENT session (`isCurrent`), so
     * a replaced/killed session never reports success for its successor.
     */
    fun launchPending(context: Context, readyTimeoutMs: Long = LAUNCH_TIMEOUT_MS): Boolean {
        val engine = pendingEngine ?: return false
        val spec = pendingSpec ?: return false
        pendingEngine = null
        pendingSpec = null
        return runCatching {
            val dir = File(context.filesDir, "aether").apply { mkdirs() }
            val binFile = aetherBinary(context)
            val engineId = io.otared.core.engine.EngineManager.engineIdFromCorePref(engine)
            val startedAt = System.currentTimeMillis()
            val builder = ProcessBuilder(listOf(binFile.absolutePath) + spec.arguments)
                .directory(dir)
                .redirectErrorStream(true)
            builder.environment().putAll(spec.environment)
            val proc = builder.start()
            process = proc
            val myGen = generation + 1
            generation = myGen
            EngineLog.step(context, "core: $engine process spawned gen=$myGen bin=${binFile.name}")
            io.otared.core.engine.EngineManager.appendLog(engineId, "process spawned (gen=$myGen)")
            // v138 READY-word latch + output pump. The pump feeds the engine
            // log (full-width lines now — 160 chars cut the core's own error
            // messages mid-sentence in the code137 log) and latches the core's
            // READY word so the gate below can see it.
            val readyWordSeen = java.util.concurrent.atomic.AtomicBoolean(false)
            val pump = Thread {
                runCatching {
                    proc.inputStream.bufferedReader().forEachLine { line ->
                        if (line.isBlank()) return@forEachLine
                        if (line.contains(CoreProcessSpec.CORE_READY_WORD)) readyWordSeen.set(true)
                        val safe = io.otared.vpn.support.SupportRedactor.mask(line.take(400))
                        EngineLog.step(OtaredApplication.instance, "core[$engine]: $safe")
                        io.otared.core.engine.EngineManager.appendLog(engineId, safe)
                    }
                }
            }.apply { isDaemon = true; name = "core-output-$myGen" }
            pump.start()
            val port = spec.bindEndpoint.substringAfterLast(':').toInt()
            val deadline = System.currentTimeMillis() + readyTimeoutMs
            var ok = false
            var aborted = false
            while (System.currentTimeMillis() < deadline) {
                // abort (a): the child died (killed / crashed) — stop waiting NOW
                val exit = runCatching { proc.exitValue() }.getOrNull()
                if (exit != null) {
                    aborted = true
                    lastCoreReport = "$engine process exited (code=$exit) before its tunnel came up"
                    break
                }
                // abort (b): this launch no longer belongs to the live session
                if (!isCurrent(myGen)) {
                    aborted = true
                    lastCoreReport = "$engine launch superseded (gen=$myGen) — aborting the wait"
                    break
                }
                // ready: the core's own READY word, or a real SOCKS5 greeting
                if (readyWordSeen.get() || socksGreetingOnce(port)) { ok = true; break }
                runCatching { Thread.sleep(400) }
            }
            if (!ok && !aborted) {
                lastCoreReport = "$engine tunnel did not come up within ${readyTimeoutMs / 1000}s " +
                    "(no READY word, no SOCKS greeting; exit=${runCatching { proc.exitValue() }.getOrDefault("running")})"
            }
            if (aborted) {
                EngineLog.step(context, "core: ABORT — $lastCoreReport")
                destroyQuietly(proc)
                if (process === proc) process = null
                EngineHealthMonitor.record(engine, EngineHealthMonitor.Kind.ANOMALY, "aborted: $lastCoreReport")
                return false
            }
            if (!ok) {
                EngineLog.step(context, "core: FAIL — $lastCoreReport")
                EngineHealthMonitor.record(engine, EngineHealthMonitor.Kind.ANOMALY, lastCoreReport)
                destroyQuietly(proc)
                if (process === proc) process = null
                return false
            }
            activeEndpoint = spec.bindEndpoint
            lastCoreReport = "$engine up: ${spec.bindEndpoint} tunnel-up=${System.currentTimeMillis() - startedAt}ms gen=$myGen (upstream socks5://${CoreProcessSpec.CORE_EGRESS_ENDPOINT})"
            EngineLog.step(context, "core: $lastCoreReport")
            EngineHealthMonitor.record(engine, EngineHealthMonitor.Kind.INFO, lastCoreReport)
            true
        }.getOrElse {
            lastCoreReport = "spawn failed: ${it.javaClass.simpleName}: ${it.message}"
            EngineLog.step(context, "core: FAIL — $lastCoreReport (binary: ${aetherBinary(context).absolutePath})")
            EngineHealthMonitor.record(engine, EngineHealthMonitor.Kind.ANOMALY, lastCoreReport)
            false
        }
    }

    /** v138: does [gen] still belong to the live session? A stop/replace retires it. */
    private fun isCurrent(gen: Long): Boolean = process != null && generation == gen

    /**
     * v138 — TRUE direct-path fallback: clears the reserved endpoint so the
     * NEXT config build routes through the DIRECT vless outbound (the
     * code137 device log kept the dead socks→1819 outbound in place after a
     * failed core launch — "FALLBACK ACTIVE" was a label while every egress
     * probe hit the dead listener and timed out: a black hole, not a
     * fallback). The caller rebuilds + re-starts the service right after.
     */
    fun forceDirect(reason: String) {
        activeEndpoint = null
        pendingEngine = null
        pendingSpec = null
        process?.let { destroyQuietly(it) }
        process = null
        markFallback(true)
        EngineLog.step(
            OtaredApplication.instance,
            "core: forceDirect — $reason; the config will be rebuilt on the DIRECT sing-box path",
        )
    }

    /** v138: one SOCKS5 greeting attempt (no retry loop — the caller polls). */
    private fun socksGreetingOnce(port: Int): Boolean = runCatching {
        Socket().use { s ->
            s.connect(InetSocketAddress(CoreProcessSpec.BIND_ADDRESS, port), 700)
            s.soTimeout = 700
            val out = s.getOutputStream()
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            val reply = ByteArray(2)
            val n = s.getInputStream().read(reply)
            n >= 2 && reply[0] == 0x05.toByte() && reply[1] == 0x00.toByte()
        }
    }.getOrDefault(false)

    /** v138: Otared Multi-Engine warm-up budget (30s) — MASQUE enrollment is slower than 20s on mobile. */
    private const val LAUNCH_TIMEOUT_MS = 30_000L
    /**
     * v137 legacy direct path: prepare + spawn WITHOUT the deferred handoff.
     * Only for callers that own the launch order themselves — the session
     * flow uses [prepare] (coordinator) + [launchPending] (service).
     */
    fun start(engine: String, context: Context): Boolean =
        prepare(engine, context) && launchPending(context)

    /**
     * v137 — the REAL readiness probe: a SOCKS5 greeting handshake. The core
     * binds its listener immediately but ANSWERS only once its tunnel is up
     * (before that, connections sit in the backlog with no reply — Otared Multi-Engine
     * SocksAnswers). A bare TCP connect would therefore report ready while
     * the tunnel carries nothing — exactly what the code136 device log showed
     * (warmup=217ms, then every egress probe timed out). JVM-testable.
     */
    fun socksGreetingAnswers(port: Int, timeoutMs: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            val answered = runCatching {
                Socket().use { s ->
                    s.connect(InetSocketAddress(CoreProcessSpec.BIND_ADDRESS, port), 1_000)
                    s.soTimeout = 1_000
                    val out = s.getOutputStream()
                    out.write(byteArrayOf(0x05, 0x01, 0x00)) // SOCKS5: 1 method, no-auth
                    out.flush()
                    val reply = ByteArray(2)
                    val n = s.getInputStream().read(reply) // -1 = closed silently (tunnel not up)
                    n >= 2 && reply[0] == 0x05.toByte() && reply[1] == 0x00.toByte()
                }
            }.getOrDefault(false)
            if (answered) return true
            runCatching { Thread.sleep(400) }
        }
        return false
    }

    /**
     * v135 Otared Multi-Engine parity (PsiphonServerList.entriesFile): the shipped signed
     * Psiphon server list lives in assets; the core takes a real file path.
     * Copies the list (and its stamp) into app storage once, refreshing when
     * the shipped stamp changes. Best-effort: without a list the core still
     * boots on its builtin entries.
     */
    private fun copyShippedServerList(context: Context) {
        runCatching {
            val dat = File(context.filesDir, "psiphon_servers.dat")
            val stamp = File(context.filesDir, "psiphon_servers.stamp")
            val assetStamp = runCatching { context.assets.open("psiphon_servers.stamp").use { it.readBytes() } }.getOrNull()
            val localStamp = if (stamp.exists()) runCatching { stamp.readBytes() }.getOrNull() else null
            val current = if (dat.exists()) runCatching { dat.readBytes() }.getOrNull() else null
            val fresh = assetStamp != null && !java.util.Arrays.equals(assetStamp, localStamp)
            // v142: also re-copy when the existing file is STILL the raw zlib
            // store bundle (the pre-142 verbatim copy) — the stamp alone would
            // keep the unusable format forever.
            val staleFormat = current != null && !io.otared.core.engine.PsiphonServerList.looksUnwrapped(current)
            if (fresh || current == null || staleFormat) {
                val raw = context.assets.open("psiphon_servers.dat").use { it.readBytes() }
                // v142 INPUT REPAIR (device log 21:21: "encoding/hex: invalid byte
                // U+0078 'x'"): the aether core's embedded-entry importer reads ONE
                // HEX-ENCODED entry per line (psiphon-tunnel-core serverEntry.go:
                // hex.DecodeString per scanner line), while the shipped Otared Multi-Engine
                // asset is the zlib {"data": "<hex>"} store bundle — its first
                // byte 0x78 IS the 'x' the decoder choked on. Unwrap at copy time;
                // the ASSET itself stays byte-identical (provenance preserved) and
                // no entry data is touched, filtered or synthesized.
                val unwrapped = runCatching { io.otared.core.engine.PsiphonServerList.buildEmbeddedEntryFile(raw) }
                if (unwrapped.isSuccess) {
                    val file = unwrapped.getOrDefault(byteArrayOf())
                    dat.writeBytes(file)
                    EngineLog.step(
                        context,
                        "core: shipped psiphon server list UNWRAPPED — ${file.size} bytes of hex-encoded entry lines " +
                            "from the official Otared Multi-Engine store bundle (${raw.size} bytes zlib)",
                    )
                } else {
                    dat.writeBytes(raw)
                    EngineLog.step(
                        context,
                        "core: shipped psiphon server list copied VERBATIM — unwrap failed: " +
                            "${unwrapped.exceptionOrNull()?.message ?: "unknown"} (the core's hex importer may reject this format)",
                    )
                }
                assetStamp?.let { bytes -> stamp.outputStream().use { it.write(bytes) } }
            }
        } // best-effort — a missing list is not fatal (core builtin entries)
    }

    /** v137: superseded by [socksGreetingAnswers] — the bare TCP connect lied. */

    fun stopAll(expectedGen: Long? = null) {
        // v149 CODE148-LOG FIX (PSIPHON exit=143): a stop belonging to an
        // OLDER generation — the AUTO-measurement teardown landing mid-connect,
        // a late user-stop — used to destroy whatever `process` held, including
        // the fresh spawn of a NEW session that had just gone through
        // prepare→launch. The code148 device log rode exactly that: PSIPHON
        // gen=3 SIGTERM'd ~150ms after spawn → exit 143 → ABORT → silent
        // DIRECT fallback. A generation-scoped stop skips EVERYTHING (the
        // destroy AND the pending-spawn cancel AND the fallback flag) when a
        // newer session already owns the slot; unconditional callers
        // (prepare(), the connect-failure path) own the transition and keep
        // passing null.
        if (expectedGen != null && generation != expectedGen) {
            EngineLog.step(
                OtaredApplication.instance,
                "core: stale stop skipped (session gen=$expectedGen, live gen=$generation) — the live session survives (v149)",
            )
            return
        }
        val proc = process
        process = null
        activeEndpoint = null
        // v137: a stop during the prepare→launch window must cancel the
        // deferred spawn — never launch a core for a session the user killed.
        pendingEngine = null
        pendingSpec = null
        // v135: a stopped session clears the fallback state too — the next
        // DebugCenter read reflects the NEW attempt, not the old one.
        markFallback(false)
        if (proc == null) return
        EngineLog.step(OtaredApplication.instance, "core: stopping core process (gen=$generation)")
        destroyQuietly(proc)
    }

    private fun destroyQuietly(proc: Process) {
        runCatching { proc.destroy() }
        runCatching {
            if (proc.isAlive) {
                proc.waitFor(1_500, java.util.concurrent.TimeUnit.MILLISECONDS)
                if (proc.isAlive) proc.destroyForcibly()
            }
        }
    }

    private fun buildSpec(engine: String, context: Context): CoreProcessSpec.Spec? {
        val (aetherOk, psiphonOk) = binariesPresent(context)
        val blocker = CoreProcessSpec.validate(engine, aetherOk, psiphonOk)
        if (blocker != null) {
            lastCoreReport = blocker
            return null
        }
        val workDir = File(context.filesDir, "aether").apply { mkdirs() }
        val psiphonDir = File(workDir, "psiphon").apply { mkdirs() }.absolutePath
        val entries = File(context.filesDir, "psiphon_servers.dat")
        // Otared Multi-Engine parity (AetherCoreManager.kt:153-187): write DNS overlay JSON so
        // Linux-built Go psiphon-tunnel-core resolves DNS on Android (no /etc/resolv.conf).
        val overlayPath = if (engine == CoreProcessSpec.ENGINE_PSIPHON) {
            val f = File(workDir, "psiphon-overlay.json")
            runCatching {
                if (!f.exists() || f.readText() != CoreProcessSpec.PSIPHON_OVERLAY_JSON) {
                    f.writeText(CoreProcessSpec.PSIPHON_OVERLAY_JSON, Charsets.UTF_8)
                }
                f.absolutePath
            }.getOrNull()
        } else null
        return CoreProcessSpec.forAetherOrTransport(
            engine = engine,
            workDir = workDir.absolutePath,
            cacheDir = context.cacheDir.absolutePath,
            psiphonBinPath = if (psiphonOk) psiphonBinary(context).absolutePath else null,
            psiphonDir = psiphonDir,
            entriesPath = CoreProcessSpec.resolveEntriesPath(entries.absolutePath, entries.exists()),
            psiphonOverlayPath = overlayPath,
            masqueSni = SettingsRepository.aetherMasqueSni,
            psiphonRegion = SettingsRepository.psiphonRegion.takeIf { it.isNotBlank() },
        )
    }

    // ---------- v141 AUTO MEASUREMENT (the missing v134 prober) ----------

    /**
     * v141 AUTO REPAIR (locked prompt §4: manual vs Auto): the v134 design
     * ("AUTO resolves to the measured-best core", SmartEngineSelector +
     * SettingsRepository.cachedBestCore) had NO prober wired — cachedBestCore
     * had zero writers, so AUTO always collapsed to the direct sing-box path
     * and the target cores NEVER ran under AUTO. This is the missing
     * measurement step, Otared Multi-Engine-style: each candidate core is spawned ALONE —
     * NO sing-box inbounds yet, NO TUN yet, therefore NO --upstream and no
     * routing loop (the core dials its own tunnel via the physical network) —
     * and the real end-to-end RTT through its local SOCKS listener is
     * measured with a genuine SOCKS5 CONNECT. The caller feeds the probes to
     * SmartEngineSelector.choose and persists the winner.
     *
     * Between candidates everything is stopped (no orphan, no port clash on
     * 1819). Exceptions become per-probe errors — never a throw into the
     * connect path.
     */
    fun measureCandidates(context: Context, rttBudgetMs: Long): List<io.otared.core.engine.SmartEngineSelector.Probe> {
        val (aetherOk, psiphonOk) = binariesPresent(context)
        val candidates = buildList {
            if (aetherOk) add(CoreProcessSpec.ENGINE_AETHER)
            if (psiphonOk) add(CoreProcessSpec.ENGINE_PSIPHON)
        }
        // v150 CODE149-LOG FIX: two overlapping AUTO measurements (the user
        // double-tapped connect) raced each other's probes — the second
        // measurement's prepare() (an unconditional stopAll by design — it
        // owns the transition) SIGTERM'd the FIRST measurement's live PSIPHON
        // probe ~250ms after spawn (code149 log: "ABORT — PSIPHON process
        // exited (code=143)" right after start, followed by TWO "stale stop
        // skipped" lines — the v149 guard caught the late teardowns, but the
        // overlap itself was unguarded). Measurements are now single-flight:
        // a second entry while one runs returns an EMPTY result and the
        // caller falls through to the honest SINGBOX choice — the first
        // measurement keeps its probe alive and its verdict is still applied.
        if (!measurementInFlight.compareAndSet(false, true)) {
            EngineLog.step(context, "core: AUTO measurement already in flight — this attempt spawns and kills nothing (v150)")
            return emptyList()
        }
        try {
            return candidates.map { engine ->
                var rtt: Int? = null
                var error: String? = null
                // v149: the generation THIS probe owns — launchPending bumps the
                // generation on its spawn. The teardown below may only destroy a
                // process still owned by THIS probe; if a real session's connect
                // superseded the probe meanwhile (the code148 exit=143 kill),
                // the stale stop skips itself.
                var myGen = generation
                runCatching {
                    if (prepareForMeasurement(engine, context) && launchPending(context, measureReadyBudgetMs(engine))) {
                        myGen = generation
                        val port = activeEndpoint?.substringAfterLast(':')?.toInt()
                            ?: error("no measurement endpoint reserved")
                        rtt = socksConnectRtt(port, rttBudgetMs)
                        if (rtt == null) error = "no end-to-end SOCKS dial within ${rttBudgetMs}ms"
                    } else {
                        error = lastCoreReport
                    }
                }.onFailure { error = "${it.javaClass.simpleName}: ${it.message}" }
                stopAll(expectedGen = myGen)
                io.otared.core.engine.SmartEngineSelector.Probe(
                    engine = if (engine == CoreProcessSpec.ENGINE_AETHER) {
                        io.otared.core.engine.SmartEngineSelector.Selection.AETHER
                    } else {
                        io.otared.core.engine.SmartEngineSelector.Selection.PSIPHON
                    },
                    rttMs = rtt,
                    error = error,
                )
            }
        } finally {
            measurementInFlight.set(false)
        }
    }

    /**
     * v150 CODE149-LOG FIX: per-engine measurement ready budget. The code149
     * device log cut the PSIPHON probe off at 15s while the core was ALIVE
     * and PROGRESSING (exit=running; "psiphon can leave from: 29 countries" —
     * its server list had loaded) and the meek-front DNS lookups kept failing
     * (tactics fetch blocked). PSIPHON provisioning on a hostile resolver
     * routinely takes 30-60s before its READY word; 15s misjudged a healthy
     * but slow core as failed and AUTO never selected it. AETHER keeps the
     * original fast budget. The readiness GATE itself is untouched — a probe
     * without the core's READY word or a real SOCKS greeting is still a
     * failure, and a running process is never reported as ready.
     */
    private fun measureReadyBudgetMs(engine: String): Long =
        if (engine == CoreProcessSpec.ENGINE_PSIPHON) 45_000L else MEASURE_READY_TIMEOUT_MS

    /**
     * v141: prepare() WITHOUT the deferred --upstream append — measurement
     * runs before the sing-box service exists (no core-egress inbound to
     * dial through, no TUN to loop into). Everything else (stop-old, server
     * list copy, spec build, endpoint reservation) is identical.
     */
    fun prepareForMeasurement(engine: String, context: Context): Boolean {
        stopAll()
        copyShippedServerList(context)
        val spec = runCatching { buildSpec(engine, context) }.getOrElse {
            lastCoreReport = "spec build failed: ${it.javaClass.simpleName}: ${it.message}"
            return false
        }
        if (spec == null) return false
        pendingSpec = spec
        pendingEngine = engine
        activeEndpoint = spec.bindEndpoint
        EngineLog.step(context, "core: $engine prepared for MEASUREMENT (no upstream — no sing-box yet, no TUN, no loop)")
        return true
    }

    /**
     * v141: REAL end-to-end RTT through a running core's local SOCKS5
     * listener — greeting handshake, then a genuine CONNECT to a public
     * target (1.1.1.1:443) carried by the core's tunnel, timed. Retries
     * within [budgetMs] (the tunnel may still be provisioning), returns null
     * when the core never carried a dial. JVM-testable (pure java.net; no
     * Android types) — see CoreProcessSocksRttTest.
     */
    fun socksConnectRtt(port: Int, budgetMs: Long): Int? {
        val deadline = System.currentTimeMillis() + budgetMs
        while (System.currentTimeMillis() < deadline) {
            val t0 = System.currentTimeMillis()
            val connected = runCatching {
                Socket().use { s ->
                    s.connect(InetSocketAddress(CoreProcessSpec.BIND_ADDRESS, port), 1_000)
                    s.soTimeout = 1_000
                    val out = s.getOutputStream()
                    out.write(byteArrayOf(0x05, 0x01, 0x00))
                    out.flush()
                    val greeting = ByteArray(2)
                    if (s.getInputStream().read(greeting) < 2) return@use false
                    if (greeting[0] != 0x05.toByte() || greeting[1] != 0x00.toByte()) return@use false
                    // SOCKS5 CONNECT (VER=5 CMD=1 RSV=0 ATYP=1 IPv4) to 1.1.1.1:443
                    val addr = java.net.InetAddress.getByName(SOCKS_RTT_TARGET).address
                    val tail = byteArrayOf(0x05, 0x01, 0x00, 0x01) + addr + byteArrayOf(
                        (SOCKS_RTT_TARGET_PORT shr 8).toByte(), (SOCKS_RTT_TARGET_PORT and 0xff).toByte(),
                    )
                    out.write(tail)
                    out.flush()
                    val reply = ByteArray(4)
                    if (s.getInputStream().read(reply) < 4) return@use false
                    reply[1] == 0x00.toByte() // REP=0 = succeeded — the tunnel carried a real dial
                }
            }.getOrDefault(false)
            if (connected) return (System.currentTimeMillis() - t0).toInt()
            runCatching { Thread.sleep(400) }
        }
        return null
    }

    private const val MEASURE_READY_TIMEOUT_MS = 15_000L
    private const val SOCKS_RTT_TARGET = "1.1.1.1"
    private const val SOCKS_RTT_TARGET_PORT = 443
}

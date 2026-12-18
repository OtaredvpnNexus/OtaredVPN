package io.otared.core.engine

import io.otared.core.builder.EngineSettings
import io.otared.core.builder.SingBoxConfigBuilder
import io.otared.core.model.ConfigType
import io.otared.core.model.ProxyConfig
import io.otared.core.model.Security
import io.otared.core.model.ServerConfig
import io.otared.core.model.StreamSettings
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v134 — Otared Core CORE CHAIN: the pure pieces of the vendored Aether/Psiphon
 * integration, pinned against the Otared Multi-Engine reference method.
 */
class EngineCoreChainTest {

    // ---------- CoreProcessSpec: the Otared Multi-Engine command recipe ----------

    @Test
    fun `aether spec opens its socks listener on the Otared Multi-Engine default port`() {
        val spec = CoreProcessSpec.forEngine(
            engine = CoreProcessSpec.ENGINE_AETHER,
            workDir = "/data/files/aether", cacheDir = "/cache",
            psiphonBinPath = null, psiphonDir = "/data/files/aether/psiphon", entriesPath = null,
        )!!
        assertEquals("libaether.so", spec.binaryName)
        assertEquals(listOf("--bind", "127.0.0.1:1819"), spec.arguments)
        assertEquals("127.0.0.1:1819", spec.bindEndpoint)
        assertEquals("/data/files/aether", spec.environment["HOME"])
        assertEquals("/cache", spec.environment["TMPDIR"])
    }

    @Test
    fun `psiphon spec runs the core in psiphon-only mode with the shipped server list`() {
        val spec = CoreProcessSpec.forEngine(
            engine = CoreProcessSpec.ENGINE_PSIPHON,
            workDir = "/w", cacheDir = "/c",
            psiphonBinPath = "/nlib/libpsiphon-tunnel-core.so",
            psiphonDir = "/w/psiphon",
            entriesPath = "/w/psiphon_servers.dat",
        )!!
        assertEquals(
            listOf(
                "--bind", "127.0.0.1:1819",
                "--psiphon-only", "--psiphon-bind", "127.0.0.1:1821",
                "--psiphon-server-entries", "/w/psiphon_servers.dat",
            ),
            spec.arguments,
        )
        assertEquals("/nlib/libpsiphon-tunnel-core.so", spec.environment["AETHER_PSIPHON_BIN"])
        assertEquals("/w/psiphon", spec.environment["AETHER_PSIPHON_DIR"])
    }

    @Test
    fun `a plain aether run carries NO psiphon flags or env`() {
        val spec = CoreProcessSpec.forEngine(
            engine = CoreProcessSpec.ENGINE_AETHER,
            workDir = "/w", cacheDir = "/c",
            psiphonBinPath = "/nlib/libpsiphon-tunnel-core.so",
            psiphonDir = "/w/psiphon", entriesPath = "/w/psiphon_servers.dat",
        )!!
        assertTrue(spec.arguments.none { it.startsWith("--psiphon") })
        assertFalse(spec.environment.containsKey("AETHER_PSIPHON_BIN"))
    }

    @Test
    fun `unknown engines have no core spec - the caller falls back to the direct path`() {
        assertNull(CoreProcessSpec.forEngine("SINGBOX", "/w", "/c", null, "/p", null))
        assertNull(CoreProcessSpec.forEngine("AUTO", "/w", "/c", null, "/p", null))
    }

    @Test
    fun `v137 upstream flag sends the core dialing through the protected core-egress inbound`() {
        val spec = CoreProcessSpec.forEngine(
            engine = CoreProcessSpec.ENGINE_AETHER,
            workDir = "/w", cacheDir = "/c",
            psiphonBinPath = null, psiphonDir = "/p", entriesPath = null,
            upstreamEndpoint = CoreProcessSpec.CORE_EGRESS_ENDPOINT,
        )!!
        // the loop fix: the child process dials through the app's protected
        // secondary inbound, never directly into the TUN
        assertEquals(
            listOf("--bind", "127.0.0.1:1819", "--upstream", "socks5://127.0.0.1:1822"),
            spec.arguments,
        )
        assertEquals(1822, CoreProcessSpec.CORE_EGRESS_PORT)
    }

    @Test
    fun `v137 psiphon spec keeps entries AND the upstream flag`() {
        val spec = CoreProcessSpec.forEngine(
            engine = CoreProcessSpec.ENGINE_PSIPHON,
            workDir = "/w", cacheDir = "/c",
            psiphonBinPath = "/nlib/libpsiphon-tunnel-core.so",
            psiphonDir = "/w/psiphon",
            entriesPath = "/w/psiphon_servers.dat",
            upstreamEndpoint = CoreProcessSpec.CORE_EGRESS_ENDPOINT,
        )!!
        assertEquals(
            listOf(
                "--bind", "127.0.0.1:1819",
                "--psiphon-only", "--psiphon-bind", "127.0.0.1:1821",
                "--psiphon-server-entries", "/w/psiphon_servers.dat",
                "--upstream", "socks5://127.0.0.1:1822",
            ),
            spec.arguments,
        )
    }

    // ---------- SmartEngineSelector: the measured-best policy ----------

    private fun probe(engine: SmartEngineSelector.Selection, rtt: Int?, err: String? = null) =
        SmartEngineSelector.Probe(engine, rtt, err)

    @Test
    fun `the lowest measured rtt wins`() {
        val (choice, why) = SmartEngineSelector.choose(
            listOf(probe(SmartEngineSelector.Selection.SINGBOX, 400), probe(SmartEngineSelector.Selection.AETHER, 180)),
        )
        assertEquals(SmartEngineSelector.Selection.AETHER, choice)
        assertTrue(why.contains("rtt=180"))
    }

    @Test
    fun `the previous choice is sticky - a rival must win by more than the bonus`() {
        val p = SmartEngineSelector.Policy(stickinessBonusMs = 150)
        // rival is only 100ms better than the incumbent → incumbent stays
        val (_, why1) = SmartEngineSelector.choose(
            listOf(probe(SmartEngineSelector.Selection.AETHER, 300), probe(SmartEngineSelector.Selection.PSIPHON, 200)),
            previous = SmartEngineSelector.Selection.AETHER, policy = p,
        )
        assertEquals(SmartEngineSelector.Selection.AETHER, SmartEngineSelector.choose(
            listOf(probe(SmartEngineSelector.Selection.AETHER, 300), probe(SmartEngineSelector.Selection.PSIPHON, 200)),
            previous = SmartEngineSelector.Selection.AETHER, policy = p,
        ).first)
        // rival is 400ms better → it takes over
        assertEquals(SmartEngineSelector.Selection.PSIPHON, SmartEngineSelector.choose(
            listOf(probe(SmartEngineSelector.Selection.AETHER, 600), probe(SmartEngineSelector.Selection.PSIPHON, 200)),
            previous = SmartEngineSelector.Selection.AETHER, policy = p,
        ).first)
    }

    @Test
    fun `a failed core loses to any answering core`() {
        val (choice, _) = SmartEngineSelector.choose(
            listOf(
                probe(SmartEngineSelector.Selection.AETHER, null, "listener never opened"),
                probe(SmartEngineSelector.Selection.PSIPHON, 900),
            ),
        )
        assertEquals(SmartEngineSelector.Selection.PSIPHON, choice)
    }

    @Test
    fun `when every probe fails the direct sing-box path is kept`() {
        val (choice, why) = SmartEngineSelector.choose(
            listOf(
                probe(SmartEngineSelector.Selection.AETHER, null, "x"),
                probe(SmartEngineSelector.Selection.PSIPHON, null, "y"),
            ),
        )
        assertEquals(SmartEngineSelector.Selection.SINGBOX, choice)
        assertTrue(why.contains("no core answered"))
    }

    // ---------- Builder: the socks-outbound chain ----------

    private fun vless(fp: String? = null): ServerConfig = ServerConfig(
        type = ConfigType.VLESS,
        server = "198.51.100.10",
        port = 443,
        proxy = ProxyConfig.Vless(uuid = "11111111-2222-3333-4444-555555555555", flow = null),
        stream = StreamSettings(security = Security.TLS, sni = "example.com", fingerprint = fp),
    )

    private fun build(cfg: ServerConfig, settings: EngineSettings): JsonObject =
        Json.parseToJsonElement(SingBoxConfigBuilder.build(cfg, settings).toString()).jsonObject

    @Test
    fun `an active core endpoint replaces the direct outbound with a socks outbound into the core`() {
        val cfg = build(vless(), EngineSettings(coreSocksEndpoint = "127.0.0.1:1819"))
        val outbounds = cfg["outbounds"]!!.jsonArray.map { it.jsonObject }
        val socks = outbounds.filter { it["type"]!!.jsonPrimitive.content == "socks" }
        assertEquals(1, socks.size)
        assertEquals("proxy", socks[0]["tag"]!!.jsonPrimitive.content)
        assertEquals("127.0.0.1", socks[0]["server"]!!.jsonPrimitive.content)
        assertEquals(1819, socks[0]["server_port"]!!.jsonPrimitive.content.toInt())
        // the vless outbound is GONE — the core IS the tunnel
        assertTrue(outbounds.none { it["type"]!!.jsonPrimitive.content == "vless" })
        assertEquals("proxy", cfg["route"]!!.jsonObject["final"]!!.jsonPrimitive.content)
    }

    @Test
    fun `without a core endpoint the direct vless outbound is emitted as before`() {
        val cfg = build(vless(), EngineSettings())
        val outbounds = cfg["outbounds"]!!.jsonArray.map { it.jsonObject }
        assertTrue(outbounds.any { it["type"]!!.jsonPrimitive.content == "vless" })
        assertTrue(outbounds.none { it["type"]!!.jsonPrimitive.content == "socks" })
    }

    @Test
    fun `Otared Core fingerprint=unsafe maps DOCUMENTED-LOSSY to sing-box randomized`() {
        val cfg = build(vless(fp = "unsafe"), EngineSettings())
        val outbounds = cfg["outbounds"]!!.jsonArray.map { it.jsonObject }
        val vless = outbounds.first { it["type"]!!.jsonPrimitive.content == "vless" }
        val utls = vless["tls"]!!.jsonObject["utls"]!!.jsonObject
        assertEquals("randomized", utls["fingerprint"]!!.jsonPrimitive.content)
    }

    // ---------- v135: shipped-list resolution + failure-path purity ----------

    @Test
    fun `the shipped server list is passed only when the copied file really exists`() {
        assertEquals("/data/psiphon_servers.dat", CoreProcessSpec.resolveEntriesPath("/data/psiphon_servers.dat", true))
        assertNull(CoreProcessSpec.resolveEntriesPath("/data/psiphon_servers.dat", false))
        assertNull(CoreProcessSpec.resolveEntriesPath(null, true))
    }

    @Test
    fun `a psiphon spec WITHOUT a copied list drops the flag - the core boots on builtin entries`() {
        val spec = CoreProcessSpec.forEngine(
            engine = CoreProcessSpec.ENGINE_PSIPHON,
            workDir = "/w", cacheDir = "/c",
            psiphonBinPath = "/nlib/libpsiphon-tunnel-core.so",
            psiphonDir = "/w/psiphon", entriesPath = null,
        )!!
        assertTrue(spec.arguments.none { it == "--psiphon-server-entries" })
        // the psiphon bind and the client handoff still go out
        assertTrue(spec.arguments.contains("--psiphon-only"))
        assertEquals("/nlib/libpsiphon-tunnel-core.so", spec.environment["AETHER_PSIPHON_BIN"])
    }
}

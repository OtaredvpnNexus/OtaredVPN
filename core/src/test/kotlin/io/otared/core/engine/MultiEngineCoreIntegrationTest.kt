package io.otared.core.engine

import io.otared.core.model.ConfigType
import io.otared.core.model.Security
import io.otared.core.parser.LinkParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Automated unit tests for multi-engine core management & TLS validation:
 *  - EngineManager isolation, enable/disable, lazy availability, no silent fallback, lifecycle states
 *  - TlsSettingsValidator (WS ALPN safeguard, plaintext opt-in enforcement)
 *  - CoreProcessSpec env/flag recipes (SSL_CERT_DIR, psiphon overlay, MASQUE SNI, Tor)
 *  - Legacy "XRAY" core preference safe migration to SINGBOX
 */
class MultiEngineCoreIntegrationTest {

    @Before
    fun resetState() {
        EngineManager.resetForTest()
    }

    // ---------- EngineManager: Isolation, Enable/Disable & No Silent Fallback ----------

    @Test
    fun `EngineManager separates core engines and transport providers without removed Xray fork`() {
        val all = EngineManager.snapshot()
        val coreIds = all.filter { it.category == EngineCategory.CORE_ENGINE }.map { it.id }.toSet()
        val transportIds = all.filter { it.category == EngineCategory.TRANSPORT_PROVIDER }.map { it.id }.toSet()
        assertEquals(
            setOf(EngineId.OPENVPN, EngineId.WIREGUARD, EngineId.SINGBOX, EngineId.V2FLY, EngineId.AETHER),
            coreIds,
        )
        assertEquals(setOf(EngineId.PSIPHON, EngineId.TOR), transportIds)
        assertEquals(EngineId.SINGBOX, EngineManager.engineIdFromCorePref("XRAY"))
    }

    @Test
    fun `disabled engine is rejected on start and never falls back to another engine`() {
        EngineManager.updateAvailability(EngineId.AETHER, true)
        assertTrue(EngineManager.setEnabled(EngineId.AETHER, false))
        assertEquals(EngineRuntimeStatus.DISABLED, EngineManager.info(EngineId.AETHER)!!.status)
        val res = EngineManager.resolveForStart(EngineId.AETHER)
        assertTrue(res is EngineSelectionResult.Rejected)
        val rej = res as EngineSelectionResult.Rejected
        assertEquals(EngineId.AETHER, rej.engine)
        assertTrue(rej.reasonEn.contains("disabled", ignoreCase = true))
    }

    @Test
    fun `failure in Aether or Psiphon does NOT corrupt OpenVPN, WireGuard, or sing-box`() {
        EngineManager.updateAvailability(EngineId.PSIPHON, true)
        EngineManager.updateAvailability(EngineId.AETHER, true)
        EngineManager.markConnectionFailed(EngineId.PSIPHON, "psiphon test failure")
        EngineManager.markInitFailed(EngineId.AETHER, "aether binary error")

        assertEquals(EngineRuntimeStatus.CONNECTION_FAILED, EngineManager.info(EngineId.PSIPHON)!!.status)
        assertEquals(EngineRuntimeStatus.INITIALIZATION_FAILED, EngineManager.info(EngineId.AETHER)!!.status)
        // Other engines remain completely healthy & isolated
        assertEquals(EngineRuntimeStatus.ENABLED, EngineManager.info(EngineId.OPENVPN)!!.status)
        assertEquals(EngineRuntimeStatus.ENABLED, EngineManager.info(EngineId.WIREGUARD)!!.status)
        assertEquals(EngineRuntimeStatus.ENABLED, EngineManager.info(EngineId.SINGBOX)!!.status)
        assertNull(EngineManager.info(EngineId.OPENVPN)!!.lastError)
        assertNull(EngineManager.info(EngineId.SINGBOX)!!.lastError)
    }

    @Test
    fun `v2fly is strictly unsupported and cannot be toggled on`() {
        assertFalse(EngineManager.setEnabled(EngineId.V2FLY, true))
        assertEquals(EngineRuntimeStatus.UNSUPPORTED, EngineManager.info(EngineId.V2FLY)!!.status)
        assertTrue(EngineManager.resolveForStart(EngineId.V2FLY) is EngineSelectionResult.Rejected)
    }

    @Test
    fun `independent logs and reset are strictly scoped per engine`() {
        EngineManager.appendLog(EngineId.AETHER, "aether log line 1")
        EngineManager.appendLog(EngineId.OPENVPN, "ovpn log line 1")
        assertTrue(EngineManager.info(EngineId.AETHER)!!.logs.contains("aether log line 1"))
        assertFalse(EngineManager.info(EngineId.OPENVPN)!!.logs.contains("aether log line 1"))

        EngineManager.resetEngine(EngineId.AETHER)
        assertFalse(EngineManager.info(EngineId.AETHER)!!.logs.contains("aether log line 1"))
        assertTrue(EngineManager.info(EngineId.OPENVPN)!!.logs.contains("ovpn log line 1"))
    }

    @Test
    fun `coordinator states and ordered switch sequence cover all required phases`() {
        assertEquals(9, CoordinatorState.entries.size)
        assertEquals(8, EngineManager.ENGINE_SWITCH_SEQUENCE.size)
        assertEquals(EngineSwitchStep.STOP_ACTIVE_ENGINE, EngineManager.ENGINE_SWITCH_SEQUENCE.first())
        assertEquals(EngineSwitchStep.VERIFY_ACTUAL_TRAFFIC, EngineManager.ENGINE_SWITCH_SEQUENCE.last())

        EngineManager.setCoordinatorState(CoordinatorState.INITIALIZING, EngineId.AETHER)
        assertEquals(CoordinatorState.INITIALIZING, EngineManager.coordinatorState.value)
        assertEquals(EngineId.AETHER, EngineManager.activeEngineId.value)
        EngineManager.setCoordinatorState(CoordinatorState.DISCONNECTED)
        assertNull(EngineManager.activeEngineId.value)
    }

    // ---------- TlsSettingsValidator & LinkParser Interoperability ----------

    @Test
    fun `LinkParser parses TLS fields and applies WS ALPN safeguard`() {
        val link = "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443" +
            "?type=ws&path=%2Fws&host=cdn.example.com&security=tls&sni=sni.example.com" +
            "&fp=chrome&alpn=h2,http/1.1&cs=TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" +
            "&cp=X25519,CurveP256&esr=1&tut=15000#WSNode"
        val cfg = LinkParser.parse(link)
        assertEquals(ConfigType.VLESS, cfg.type)
        assertEquals("chrome", cfg.stream.fingerprint)
        // WS ALPN safeguard: h2,http/1.1 normalized to http/1.1
        assertEquals(listOf("http/1.1"), cfg.stream.alpn)
        assertEquals("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", cfg.stream.cipherSuites)
        assertEquals("X25519,CurveP256", cfg.stream.curvePreferences)
        assertTrue(cfg.stream.enableSessionResumption)
        assertEquals(15000, cfg.stream.tcpUserTimeout)
    }

    @Test
    fun `LinkParser supports wg scheme alias and keeps pinSHA256 out of uTLS fingerprint`() {
        val wg = LinkParser.parse("wg://PRIVKEY@1.2.3.4:51820?publicKey=PUBKEY#wg1")
        assertEquals(ConfigType.WIREGUARD, wg.type)
        val hy2 = LinkParser.parse("hy2://secret@hy.example.com:443?sni=hy.example.com&pinSHA256=deadbeef#h2")
        assertEquals("deadbeef", hy2.stream.pinnedPeerCertSha256)
        assertNull(hy2.stream.fingerprint)
    }

    @Test
    fun `plaintext VLESS and Trojan are blocked by default and allowed ONLY with explicit opt-in`() {
        val plainVless = LinkParser.parse(
            "vless://11111111-2222-3333-4444-555555555555@plain.example.com:80?type=tcp&security=none#plainVless"
        )
        assertTrue(TlsSettingsValidator.isPlaintextVlessOrTrojan(plainVless))
        assertEquals(Security.NONE, plainVless.stream.security)
        assertEquals(
            TlsSettingsValidator.TlsValidationError.PLAINTEXT_TRANSPORT_NOT_ALLOWED,
            TlsSettingsValidator.validate(plainVless, allowPlaintextVlessTrojan = false),
        )
        assertNull(TlsSettingsValidator.validate(plainVless, allowPlaintextVlessTrojan = true))
    }

    @Test
    fun `CoreProcessSpec includes Android SSL_CERT_DIR, Psiphon DNS overlay, MASQUE SNI, and Tor`() {
        val aetherSpec = CoreProcessSpec.forAetherOrTransport(
            engine = CoreProcessSpec.ENGINE_AETHER,
            workDir = "/w", cacheDir = "/c",
            psiphonBinPath = null, psiphonDir = "/p", entriesPath = null,
            upstreamEndpoint = CoreProcessSpec.CORE_EGRESS_ENDPOINT,
        )!!
        assertTrue(aetherSpec.arguments.contains("--masque-sni"))
        assertTrue(aetherSpec.arguments.contains("www.chess.com"))
        assertTrue(aetherSpec.arguments.contains("--upstream"))

        val psiphonSpec = CoreProcessSpec.forAetherOrTransport(
            engine = CoreProcessSpec.ENGINE_PSIPHON,
            workDir = "/w", cacheDir = "/c",
            psiphonBinPath = "/lib/libpsiphon-tunnel-core.so",
            psiphonDir = "/p",
            entriesPath = "/f/psiphon_servers.dat",
            psiphonOverlayPath = "/w/psiphon-overlay.json",
            psiphonRegion = "de",
        )!!
        assertEquals("/w/psiphon-overlay.json", psiphonSpec.environment[CoreProcessSpec.PSIPHON_CONFIG_ENV])
        assertEquals(CoreProcessSpec.SSL_CERT_DIR_VALUE, psiphonSpec.environment[CoreProcessSpec.SSL_CERT_DIR_ENV])
        assertTrue(psiphonSpec.arguments.contains("--psiphon-region"))
        assertTrue(psiphonSpec.arguments.contains("DE"))

        val torSpec = CoreProcessSpec.forAetherOrTransport(
            engine = CoreProcessSpec.ENGINE_TOR,
            workDir = "/w", cacheDir = "/c",
            psiphonBinPath = null, psiphonDir = "/p", entriesPath = null,
        )!!
        assertTrue(torSpec.arguments.contains("--tor-only"))
        assertTrue(torSpec.arguments.contains("--tor-bind"))
    }
}

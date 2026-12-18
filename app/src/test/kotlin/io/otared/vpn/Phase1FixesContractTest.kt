package io.otared.vpn

import io.otared.core.model.ConfigType
import io.otared.core.model.ProxyConfig
import io.otared.core.model.Security
import io.otared.core.model.ServerConfig
import io.otared.core.model.StreamSettings
import io.otared.core.parser.LinkParser
import io.otared.core.parser.OpenVpnConfParser
import io.otared.core.parser.Ovpn3Minimal
import io.otared.core.parser.WireguardConfParser
import io.otared.vpn.data.ProfileRepository
import io.otared.vpn.engine.ConnectionCoordinator
import io.otared.vpn.engine.OvpnState
import io.otared.vpn.engine.ServiceStatus
import io.otared.vpn.engine.UiStatusMapper
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Phase 1 regression test suite covering:
 *  1. Home button primary toggle decision for OpenVPN / WireGuard / VLESS;
 *  2. ProfileRepository MutableStateFlow revision/emission on in-place mutations;
 *  3. ProfileRepository.buildSingBoxConfigFor effectiveMtu clamping (VLESS 1400 / WG 1420);
 *  4. Independent protocol config pipelines (VLESS, WireGuard, OpenVPN) intact.
 */
class Phase1FixesContractTest {

    // ---- 1. Home hero toggle + OpenVPN disconnect routing ----

    @Test
    fun `primary toggle stops owning engine when OpenVPN is connected and sing-box service is stopped`() {
        val aggregate = UiStatusMapper.map(
            serviceStatus = ServiceStatus.STOPPED,
            ovpnState = OvpnState.CONNECTED,
            wgActive = false,
        )
        assertEquals(ServiceStatus.STARTED, aggregate)
        val engineStatus = when (aggregate) {
            ServiceStatus.STARTED -> ConnectionCoordinator.EngineStatus.STARTED
            ServiceStatus.STARTING, ServiceStatus.VERIFYING, ServiceStatus.RECONNECTING ->
                ConnectionCoordinator.EngineStatus.STARTING
            ServiceStatus.STOPPING -> ConnectionCoordinator.EngineStatus.STOPPING
            else -> ConnectionCoordinator.EngineStatus.STOPPED
        }
        assertEquals(ConnectionCoordinator.ToggleAction.STOP, ConnectionCoordinator.decidePrimaryToggle(engineStatus))
        assertTrue(UiStatusMapper.openVpnOwnsSession(OvpnState.CONNECTED))
    }

    @Test
    fun `primary toggle ignores taps during STOPPING and cancels during STARTING`() {
        assertEquals(
            ConnectionCoordinator.ToggleAction.IGNORE,
            ConnectionCoordinator.decidePrimaryToggle(ConnectionCoordinator.EngineStatus.STOPPING),
        )
        assertEquals(
            ConnectionCoordinator.ToggleAction.STOP,
            ConnectionCoordinator.decidePrimaryToggle(ConnectionCoordinator.EngineStatus.STARTING),
        )
        assertEquals(
            ConnectionCoordinator.ToggleAction.START,
            ConnectionCoordinator.decidePrimaryToggle(ConnectionCoordinator.EngineStatus.STOPPED),
        )
    }

    // ---- 2. ProfileRepository MutableStateFlow emission & effectiveMtu ----

    @Test
    fun `ProfileRepository emits distinct StateFlow snapshots on add, latency update, and remove`() {
        val vless = ServerConfig(
            type = ConfigType.VLESS,
            server = "phase1-test.example.com",
            port = 443,
            proxy = ProxyConfig.Vless(uuid = "11111111-2222-3333-4444-555555555555"),
            stream = StreamSettings(security = Security.TLS, sni = "phase1-test.example.com"),
            tag = "Phase1-VLESS",
        )
        val beforeAdd = ProfileRepository.store.value
        val added = ProfileRepository.addConfig(vless, "Phase1-VLESS")
        try {
            val afterAdd = ProfileRepository.store.value
            assertNotEquals("addConfig must emit a distinct StateFlow snapshot", beforeAdd, afterAdd)
            assertTrue(afterAdd.revision > beforeAdd.revision)

            ProfileRepository.updateProfile(added.id) { it.lastLatencyMs = 42 }
            val afterUpdate = ProfileRepository.store.value
            assertNotEquals("updateProfile (e.g. latency probe) must emit a distinct StateFlow snapshot", afterAdd, afterUpdate)
            assertTrue(afterUpdate.revision > afterAdd.revision)
            assertEquals(42, afterUpdate.profiles.first { it.id == added.id }.lastLatencyMs)
        } finally {
            val beforeRemove = ProfileRepository.store.value
            ProfileRepository.removeProfile(added.id)
            val afterRemove = ProfileRepository.store.value
            assertNotEquals("removeProfile must emit a distinct StateFlow snapshot", beforeRemove, afterRemove)
        }
    }

    @Test
    fun `VLESS buildSingBoxConfigFor clamps TUN MTU to 1400 and preserves DNS and proxy outbound`() {
        val cfg = LinkParser.parse(
            "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443" +
                "?security=tls&sni=vless.example.com&type=ws&path=%2Fws#VLESS-Test",
        )
        val profile = io.otared.vpn.data.Profile(id = 9001, name = "VLESS-Test", serverConfig = cfg)
        val jsonStr = ProfileRepository.buildSingBoxConfigFor(profile)
        val root = Json.parseToJsonElement(jsonStr).jsonObject

        val tun = root["inbounds"]!!.jsonArray.first { it.jsonObject["type"]!!.jsonPrimitive.content == "tun" }.jsonObject
        val mtu = tun["mtu"]!!.jsonPrimitive.int
        assertEquals("VLESS stream profile TUN MTU must be clamped to 1400", 1400, mtu)

        val proxy = root["outbounds"]!!.jsonArray.first { it.jsonObject["tag"]!!.jsonPrimitive.content == "proxy" }.jsonObject
        assertEquals("vless", proxy["type"]!!.jsonPrimitive.content)

        val dnsServers = root["dns"]!!.jsonObject["servers"]!!.jsonArray.map { it.jsonObject["tag"]!!.jsonPrimitive.content }
        assertTrue(dnsServers.contains("dns-remote"))
        assertTrue(dnsServers.contains("dns-direct"))
    }

    // ---- 3. Independent WireGuard & OpenVPN config pipeline checks ----

    @Test
    fun `WireGuard profile clamps TUN MTU to 1420 and preserves endpoint and DNS`() {
        val wgText = """
            [Interface]
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 10.66.66.2/32
            DNS = 1.1.1.1
            [Peer]
            PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
            Endpoint = 198.51.100.10:51820
            AllowedIPs = 0.0.0.0/0
        """.trimIndent()
        val cfg = WireguardConfParser.parse(wgText)
        val profile = io.otared.vpn.data.Profile(id = 9002, name = "WG-Test", serverConfig = cfg)
        val jsonStr = ProfileRepository.buildSingBoxConfigFor(profile)
        val root = Json.parseToJsonElement(jsonStr).jsonObject

        val tun = root["inbounds"]!!.jsonArray.first { it.jsonObject["type"]!!.jsonPrimitive.content == "tun" }.jsonObject
        assertEquals("WireGuard TUN MTU must be clamped to 1420", 1420, tun["mtu"]!!.jsonPrimitive.int)

        val ep = root["endpoints"]!!.jsonArray.first().jsonObject
        assertEquals("wireguard", ep["type"]!!.jsonPrimitive.content)
        val dnsFinal = root["dns"]!!.jsonObject["final"]!!.jsonPrimitive.content
        assertEquals("dns-wg-0", dnsFinal)
    }

    @Test
    fun `OpenVPN config parser and Ovpn3Minimal pipeline remain intact`() {
        val ovpnText = """
            client
            dev tun
            proto tcp
            remote 198.51.100.20 5212 tcp
            cipher AES-256-GCM
            auth-user-pass
            <ca>
            -----BEGIN CERTIFICATE-----
            TESTCERTDATA
            -----END CERTIFICATE-----
            </ca>
        """.trimIndent()
        val parsed = OpenVpnConfParser.parse(ovpnText, "OVPN-Test")
        assertEquals("198.51.100.20", parsed.host)
        assertEquals(5212, parsed.port)
        assertEquals("tcp", parsed.proto)
        assertTrue(parsed.needsUserPass)

        val minimal = Ovpn3Minimal.build(parsed.configText, parsed.host, parsed.port, parsed.proto)
        assertNotNull(minimal)
        assertTrue(minimal!!.contains("remote 198.51.100.20 5212 tcp"))
        assertTrue(minimal.contains("redirect-gateway def1"))
    }
}

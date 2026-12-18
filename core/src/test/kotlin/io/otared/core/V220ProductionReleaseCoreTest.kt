package io.otared.core

import io.otared.core.builder.SingBoxConfigBuilder
import io.otared.core.engine.DisconnectCause
import io.otared.core.engine.DisconnectWarningPolicy
import io.otared.core.engine.EngineCatalog
import io.otared.core.engine.EngineId
import io.otared.core.engine.EngineManager
import io.otared.core.engine.EngineRuntimeStatus
import io.otared.core.engine.EngineSelectionResult
import io.otared.core.model.ConfigType
import io.otared.core.model.ProxyConfig
import io.otared.core.model.Security
import io.otared.core.model.Transport
import io.otared.core.parser.ClashYamlParser
import io.otared.core.parser.ConfigSniffer
import io.otared.core.parser.JsonConfigParser
import io.otared.core.parser.LinkParser
import io.otared.core.parser.OpenVpnConfParser
import io.otared.core.parser.Ovpn3Minimal
import io.otared.core.parser.ParseException
import io.otared.core.parser.WireguardConfParser
import io.otared.core.subscription.SubscriptionParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.Base64

/**
 * Comprehensive v2.2.0 Final Production Release regression suite (Core JVM):
 *  - Section 2: Only 3 active engines (sing-box, OpenVPN, WireGuard); upcoming cores Coming Soon
 *  - Section 3: Multi-client config compatibility (V2RayNG, Hiddify, Happ, V2Box, sing-box, Xray, Clash, WG, OVPN)
 *  - Section 4: OpenVPN keepalive preservation + non-retryable auth/cert disconnect classification + 10s scheduled warning policy
 */
class V220ProductionReleaseCoreTest {

    @Before
    fun reset() {
        EngineManager.resetForTest()
    }

    // ---------- Section 2: 3-Active-Cores Policy ----------

    @Test
    fun `only sing-box OpenVPN and WireGuard are active production engines`() {
        val active = EngineManager.activeProductionEngines().map { it.id }
        assertEquals(listOf(EngineId.SINGBOX, EngineId.OPENVPN, EngineId.WIREGUARD), active)

        val upcoming = EngineManager.upcomingEngines()
        assertEquals(
            setOf(EngineId.AETHER, EngineId.PSIPHON, EngineId.TOR, EngineId.V2FLY),
            upcoming.map { it.id }.toSet(),
        )
        upcoming.forEach { u ->
            assertTrue("${u.id} must be comingSoon", u.comingSoon)
            assertFalse("${u.id} must not be toggleable", u.canToggle)
            assertFalse("${u.id} must not be enabled", u.enabled)
            assertNull("${u.id} must show zero internal errors", u.lastError)
            assertEquals(EngineRuntimeStatus.COMING_SOON, u.status)
            val res = EngineManager.resolveForStart(u.id)
            assertTrue(res is EngineSelectionResult.Rejected)
            assertEquals(
                "این هسته در حال توسعه است و در به‌روزرسانی‌های آینده به OtaredVPN اضافه خواهد شد.",
                (res as EngineSelectionResult.Rejected).reasonFa,
            )
        }
    }

    @Test
    fun `all legacy or upcoming core preferences migrate safely to SINGBOX`() {
        for (pref in listOf("SINGBOX", "AETHER", "PSIPHON", "TOR", "V2FLY", "XRAY", "AUTO", null, "")) {
            assertEquals(EngineId.SINGBOX, EngineManager.engineIdFromCorePref(pref))
        }
        assertEquals(
            setOf(EngineCatalog.SINGBOX, EngineCatalog.WIREGUARD, EngineCatalog.OPENVPN),
            EngineCatalog.implemented().map { it.id }.toSet(),
        )
    }

    // ---------- Section 3: Broad Multi-Client Config Compatibility ----------

    @Test
    fun `parses VLESS REALITY Vision with IPv6 and builds valid sing-box JSON`() {
        val link = "vless://11111111-2222-3333-4444-555555555555@[2001:db8::1]:443" +
            "?type=tcp&security=reality&flow=xtls-rprx-vision&sni=www.cloudflare.com" +
            "&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd&spx=%2F#V6Reality"
        val cfg = LinkParser.parse(link)
        assertEquals(ConfigType.VLESS, cfg.type)
        assertEquals("2001:db8::1", cfg.server)
        assertEquals(443, cfg.port)
        assertEquals(Security.REALITY, cfg.stream.security)
        assertEquals("/", cfg.stream.spiderX)
        assertEquals("xtls-rprx-vision", (cfg.proxy as ProxyConfig.Vless).flow)
        val built = SingBoxConfigBuilder.build(cfg).toString()
        assertTrue(built.contains("2001:db8::1"))
        assertTrue(built.contains("xtls-rprx-vision"))
    }

    @Test
    fun `rejects xhttp honestly without silent transport mutation`() {
        val link = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp&security=tls&sni=example.com#XhttpNode"
        val cfg = LinkParser.parse(link)
        assertEquals(Transport.XHTTP, cfg.stream.transport)
        assertEquals("xhttp", cfg.stream.unsupportedTransport)
        val ex = assertThrows(ParseException::class.java) { SingBoxConfigBuilder.build(cfg) }
        assertTrue(ex.message!!.contains("xhttp", ignoreCase = true))
    }

    @Test
    fun `parses Happ and V2Box URL-style VMess with encryption=auto without VLESS collision`() {
        val link = "vmess://11111111-2222-3333-4444-555555555555@vm.example.com:443" +
            "?encryption=auto&type=ws&path=%2Fws&host=vm.example.com&security=tls&sni=vm.example.com#HappVMess"
        val cfg = LinkParser.parse(link)
        assertEquals(ConfigType.VMESS, cfg.type)
        assertEquals("auto", (cfg.proxy as ProxyConfig.Vmess).security)
        assertEquals(Transport.WS, cfg.stream.transport)
        assertEquals(Security.TLS, cfg.stream.security)
        assertTrue(SingBoxConfigBuilder.build(cfg).toString().contains("\"type\":\"vmess\""))
    }

    @Test
    fun `parses Hiddify and V2Box WireGuard URI with lowercase params, base64 reserved, keepalive, DNS and IPv6`() {
        val priv = "cO3o+K2T7j0z+2tW3G3V5w8Y1z2A4B6C8D0E2F4G6HI="
        val pub = "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2yZ3aB4c="
        val resB64 = Base64.getEncoder().encodeToString(byteArrayOf(1, 2, 3))
        val link = "wireguard://$priv@[2001:db8::9]:51820?publickey=$pub&address=10.0.0.2/32&dns=1.1.1.1,8.8.8.8&keepalive=25&mtu=1280&reserved=$resB64#HiddifyWG"
        val cfg = LinkParser.parse(link)
        assertEquals(ConfigType.WIREGUARD, cfg.type)
        val wg = cfg.proxy as ProxyConfig.Wireguard
        assertEquals(pub, wg.peerPublicKey)
        assertEquals("[2001:db8::9]:51820", wg.peerEndpoint)
        assertEquals(listOf(1, 2, 3), wg.reserved)
        assertEquals(25, wg.persistentKeepalive)
        assertEquals(1280, wg.mtu)
        assertEquals(listOf("1.1.1.1", "8.8.8.8"), wg.dnsServers)
    }

    @Test
    fun `ConfigSniffer and SubscriptionParser support Clash YAML and sing-box JSON configs`() {
        val clashYaml = """
            proxies:
              - {name: DE-Trojan, type: trojan, server: tr.example.com, port: 443, password: secret, sni: tr.example.com}
        """.trimIndent()
        assertEquals(ConfigSniffer.Kind.CLASH_YAML, ConfigSniffer.sniff(clashYaml).kind)
        val subClash = SubscriptionParser.parseDocument(clashYaml)
        assertEquals(1, subClash.size)
        assertEquals(ConfigType.TROJAN, subClash.first().type)

        val singBoxJson = """
            {
              "outbounds": [
                {
                  "type": "vless",
                  "tag": "SB-Node",
                  "server": "sb.example.com",
                  "server_port": 443,
                  "uuid": "11111111-2222-3333-4444-555555555555",
                  "tls": { "enabled": true, "server_name": "sb.example.com" }
                }
              ]
            }
        """.trimIndent()
        assertEquals(ConfigSniffer.Kind.JSON_CONFIG, ConfigSniffer.sniff(singBoxJson).kind)
        val subJson = SubscriptionParser.parseDocument(singBoxJson)
        assertEquals(1, subJson.size)
        assertEquals(ConfigType.VLESS, subJson.first().type)
        assertNotNull(JsonConfigParser.parse(singBoxJson).first())
    }

    @Test
    fun `WireGuard conf and OpenVPN conf parsers preserve IPv6 and keepalive directives`() {
        val wgConf = """
            [Interface]
            PrivateKey = cO3o+K2T7j0z+2tW3G3V5w8Y1z2A4B6C8D0E2F4G6HI=
            Address = 10.7.0.2/32, fd00::2/128
            DNS = 1.1.1.1
            MTU = 1380
            [Peer]
            PublicKey = aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2yZ3aB4c=
            Endpoint = [2001:db8::5]:51820
            AllowedIPs = 0.0.0.0/0, ::/0
            PersistentKeepalive = 25
        """.trimIndent()
        val parsedWg = WireguardConfParser.parse(wgConf)
        assertEquals("2001:db8::5", parsedWg.server)
        assertEquals(51820, parsedWg.port)

        val ovpnRaw = """
            client
            dev tun
            proto udp
            remote vpn.example.com 1194
            keepalive 10 60
            mssfix 1360
            persist-key
            persist-tun
            data-ciphers AES-256-GCM:AES-128-GCM
            <ca>
            -----BEGIN CERTIFICATE-----
            MIIBFAKE
            -----END CERTIFICATE-----
            </ca>
        """.trimIndent()
        val parsedOvpn = OpenVpnConfParser.parse(ovpnRaw, "TestOVPN")
        assertEquals("vpn.example.com", parsedOvpn.host)
        val minimal = Ovpn3Minimal.build(parsedOvpn.configText, parsedOvpn.host, parsedOvpn.port, parsedOvpn.proto)!!
        assertTrue("keepalive must be preserved", minimal.contains("keepalive 10 60"))
        assertFalse("mssfix must stay stripped for ovpn3", minimal.contains("mssfix"))
        assertFalse("persist-tun must stay stripped", minimal.contains("persist-tun"))
        assertFalse("data-ciphers must stay stripped", minimal.contains("data-ciphers"))
        assertTrue("strong cipher fallback preserved", minimal.contains("cipher AES-256-GCM"))
    }

    // ---------- Section 4: Disconnect Cause & 10-Second Warning Policy ----------

    @Test
    fun `permanent OpenVPN failures are non-retryable and never loop reconnects`() {
        assertTrue(DisconnectWarningPolicy.isNonRetryable(DisconnectCause.AUTH_FAILURE))
        assertTrue(DisconnectWarningPolicy.isNonRetryable(DisconnectCause.CONCURRENT_SESSION))
        assertTrue(DisconnectWarningPolicy.isNonRetryable(DisconnectCause.CERT_ERROR))
        assertTrue(DisconnectWarningPolicy.isNonRetryable(DisconnectCause.USER_STOP))
        assertFalse(DisconnectWarningPolicy.isNonRetryable(DisconnectCause.NETWORK_LOSS))
        assertFalse(DisconnectWarningPolicy.isNonRetryable(DisconnectCause.SERVER_CLOSED))
    }

    @Test
    fun `10-second scheduled disconnect warning fires strictly within 1 to 10s of a real deadline`() {
        val deadline = 100_000L
        assertFalse(DisconnectWarningPolicy.shouldWarnBeforeScheduledDisconnect(null, 95_000L, null))
        assertFalse(DisconnectWarningPolicy.shouldWarnBeforeScheduledDisconnect(deadline, 89_000L, null))
        assertTrue(DisconnectWarningPolicy.shouldWarnBeforeScheduledDisconnect(deadline, 90_000L, null))
        assertTrue(DisconnectWarningPolicy.shouldWarnBeforeScheduledDisconnect(deadline, 99_999L, null))
        assertFalse(DisconnectWarningPolicy.shouldWarnBeforeScheduledDisconnect(deadline, 95_000L, deadline))
        assertFalse(DisconnectWarningPolicy.shouldWarnBeforeScheduledDisconnect(deadline, 100_000L, null))
        assertEquals("اتصال VPN شما تا 10 ثانیه دیگر قطع خواهد شد.", DisconnectWarningPolicy.MESSAGE_FA)
    }
}

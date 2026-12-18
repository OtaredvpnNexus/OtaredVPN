package io.otared.core.parser

import io.otared.core.builder.EngineSettings
import io.otared.core.builder.SingBoxConfigBuilder
import io.otared.core.model.ConfigType
import io.otared.core.model.ProxyConfig
import io.otared.core.model.ServerConfig
import io.otared.core.model.StreamSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** v2.6.0 protocol expansion: SSH/Naive/Tor/SOCKS4 links, AmneziaWG, Clash YAML, Snell. */
class ProtocolExpansionTest {

    // ---------- share links ----------

    @Test
    fun `ssh link parses user and password`() {
        val c = LinkParser.parse("ssh://admin@10.0.0.5:22?password=secret#my-ssh")
        assertEquals(ConfigType.SSH, c.type)
        val p = c.proxy as ProxyConfig.Ssh
        assertEquals("admin", p.username)
        assertEquals("secret", p.password)
        assertEquals("my-ssh", c.tag)
        assertEquals("10.0.0.5", c.server)
        assertEquals(22, c.port)
    }

    @Test
    fun `ssh link with private key keeps the key in the model`() {
        val c = LinkParser.parse("ssh://root@host.example:22?privateKey=AAAAB3%2Bx#k")
        assertEquals("AAAAB3+x", (c.proxy as ProxyConfig.Ssh).privateKey)
    }

    @Test
    fun `naive link parses credentials`() {
        val c = LinkParser.parse("naive+https://user:pw@naive.example:443#n1")
        assertEquals(ConfigType.NAIVE, c.type)
        val p = c.proxy as ProxyConfig.Naive
        assertEquals("user", p.username)
        assertEquals("pw", p.password)
    }

    @Test
    fun `socks4 link selects version 4 and socks4a selects 4a`() {
        val c4 = LinkParser.parse("socks4://127.0.0.1:1080#s4")
        assertEquals("4", (c4.proxy as ProxyConfig.Socks).socksVersion)
        val c4a = LinkParser.parse("socks4a://127.0.0.1:1080#s4a")
        assertEquals("4a", (c4a.proxy as ProxyConfig.Socks).socksVersion)
    }

    @Test
    fun `tor link becomes an honest Orbot socks profile`() {
        val c = LinkParser.parse("tor://tor#Tor")
        assertEquals(ConfigType.TOR, c.type)
        val s = c.proxy as ProxyConfig.Socks
        assertEquals("127.0.0.1", c.server)
        assertEquals(9050, c.port)
        assertEquals("Tor (via Orbot 127.0.0.1:9050)", c.tag)
        assertEquals("5", s.socksVersion)
    }

    // ---------- AmneziaWG preservation ----------

    @Test
    fun `amnezia wg conf preserves all obfuscation parameters`() {
        val conf = """
            [Interface]
            PrivateKey = aAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 10.7.0.2/32
            JC = 5
            JMIN = 40
            JMAX = 70
            S1 = 88
            S2 = 22
            H1 = 1111
            H2 = 2222
            H3 = 3333
            H4 = 4444

            [Peer]
            PublicKey = bBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
            Endpoint = 1.2.3.4:51820
            AllowedIPs = 0.0.0.0/0
        """.trimIndent()
        val c = WireguardConfParser.parse(conf)
        val p = c.proxy as ProxyConfig.Wireguard
        assertEquals(5, p.amneziaJc)
        assertEquals(40, p.amneziaJmin)
        assertEquals(70, p.amneziaJmax)
        assertEquals(88, p.amneziaS1)
        assertEquals(22, p.amneziaS2)
        assertEquals(1111, p.amneziaH1)
        assertEquals(4444, p.amneziaH4)
        assertTrue(p.hasAmnezia)
    }

    @Test
    fun `builder reports amnezia honestly instead of silently dropping`() {
        val conf = """
            [Interface]
            PrivateKey = aAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 10.7.0.2/32
            JC = 5
            H1 = 1111

            [Peer]
            PublicKey = bBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
            Endpoint = 1.2.3.4:51820
            AllowedIPs = 0.0.0.0/0
        """.trimIndent()
        val c = WireguardConfParser.parse(conf)
        val e = runCatching { SingBoxConfigBuilder.build(c, EngineSettings(mtu = 1420)) }
        assertTrue(e.isFailure)
        assertTrue(e.exceptionOrNull()!!.message!!.contains("AmneziaWG"))
    }

    // ---------- builder outbounds ----------

    @Test
    fun `ssh outbound carries user and password`() {
        val c = LinkParser.parse("ssh://admin@10.0.0.5:22?password=secret#k")
        val json = SingBoxConfigBuilder.build(c, EngineSettings(mtu = 1420)).toString()
        assertTrue(json.contains("\"type\":\"ssh\""))
        assertTrue(json.contains("\"user\":\"admin\""))
        assertTrue(json.contains("\"password\":\"secret\""))
    }

    @Test
    fun `snell outbound carries psk and version`() {
        val c = ServerConfig(
            ConfigType.SNELL, "snell.example", 8388,
            ProxyConfig.Snell(psk = "abc123", version = "4", obfs = "http", obfsPassword = "o"),
            StreamSettings(),
            tag = "sn1",
        )
        val json = SingBoxConfigBuilder.build(c, EngineSettings(mtu = 1420)).toString()
        assertTrue(json.contains("\"type\":\"snell\""))
        assertTrue(json.contains("\"psk\":\"abc123\""))
        assertTrue(json.contains("\"version\":\"4\""))
        assertTrue(json.contains("\"obfs\":\"http\""))
    }

    @Test
    fun `socks4 outbound emits version 4`() {
        val c = LinkParser.parse("socks4://127.0.0.1:1080#s4")
        val json = SingBoxConfigBuilder.build(c, EngineSettings(mtu = 1420)).toString()
        assertTrue(json.contains("\"type\":\"socks\""))
        assertTrue(json.contains("\"version\":\"4\""))
    }

    // ---------- Clash YAML ----------

    @Test
    fun `clash block-style proxies convert with honest skips`() {
        val yaml = """
            port: 7890
            proxies:
              - name: "ss-one"
                type: ss
                server: 1.2.3.4
                port: 8388
                cipher: aes-128-gcm
                password: pw1
              - name: "legacy-ssr"
                type: ssr
                server: 5.6.7.8
                port: 443
              - name: "trojan-one"
                type: trojan
                server: t.example
                port: 443
                password: tpw
                sni: real.example
                skip-cert-verify: true
        """.trimIndent()
        val r = ClashYamlParser.parse(yaml)
        assertEquals(2, r.configs.size)
        assertEquals(1, r.skipped.size)
        assertTrue(r.skipped[0].contains("ssr") && r.skipped[0].contains("not supported"))
        val ss = r.configs[0]
        assertEquals(ConfigType.SHADOWSOCKS, ss.type)
        assertEquals("aes-128-gcm", (ss.proxy as ProxyConfig.Shadowsocks).method)
        val tr = r.configs[1]
        assertEquals(ConfigType.TROJAN, tr.type)
        assertEquals("tpw", (tr.proxy as ProxyConfig.Trojan).password)
        assertTrue(tr.stream.sni == "real.example")
        assertTrue(tr.stream.allowInsecure)
    }

    @Test
    fun `clash flow-style and snell entry convert`() {
        val yaml = """
            proxies:
              - {name: mix-one, type: snell, server: s.example, port: 6160, psk: k1, version: "4"}
              - {name: vm-ws, type: vmess, server: v.example, port: 80, uuid: 11111111-2222-3333-4444-555555555555, alterId: 0, cipher: auto, network: ws, tls: false}
        """.trimIndent()
        val r = ClashYamlParser.parse(yaml)
        assertEquals(2, r.configs.size)
        val sn = r.configs[0].proxy as ProxyConfig.Snell
        assertEquals("k1", sn.psk)
        val vm = r.configs[1].proxy as ProxyConfig.Vmess
        assertEquals("11111111-2222-3333-4444-555555555555", vm.uuid)
        assertEquals(io.otared.core.model.Transport.WS, r.configs[1].stream.transport)
    }

    @Test
    fun `clash without proxies list fails with clear message`() {
        val e = runCatching { ClashYamlParser.parse("port: 7890\nmode: rule") }
        assertTrue(e.isFailure)
        assertTrue(e.exceptionOrNull()!!.message!!.contains("proxies"))
    }
}

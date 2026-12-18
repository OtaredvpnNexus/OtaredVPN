package io.otared.core

import io.otared.core.builder.EngineSettings
import io.otared.core.builder.SingBoxConfigBuilder
import io.otared.core.model.ConfigType
import io.otared.core.model.ProxyConfig
import io.otared.core.model.Security
import io.otared.core.model.ServerConfig
import io.otared.core.model.Transport
import io.otared.core.model.fingerprint
import io.otared.core.parser.LinkParser
import io.otared.core.parser.ParseException
import io.otared.core.parser.WireguardConfParser
import io.otared.core.subscription.SubscriptionParser
import io.otared.core.util.B64
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class OtaredCoreTest {

    private val json = Json { ignoreUnknownKeys = true }

    private fun parse(link: String) = LinkParser.parse(link)
    private fun cfg(link: String): ServerConfig = parse(link)

    private fun buildJson(link: String, settings: EngineSettings = EngineSettings()): JsonObject =
        SingBoxConfigBuilder.build(cfg(link), settings)

    // ---------- VLESS ----------

    @Test
    fun `vless plain tcp`() {
        val c = cfg("vless://01234567-89ab-cdef-0123-456789abcdef@1.2.3.4:443#Node%20A")
        assertEquals(ConfigType.VLESS, c.type)
        assertEquals("1.2.3.4", c.server)
        assertEquals(443, c.port)
        assertEquals("01234567-89ab-cdef-0123-456789abcdef", (c.proxy as ProxyConfig.Vless).uuid)
        assertEquals("Node A", c.tag)
        assertEquals(Security.NONE, c.stream.security)
        val out = buildJson("vless://01234567-89ab-cdef-0123-456789abcdef@1.2.3.4:443#N")
        assertEquals("vless", out.outbound()["type"]!!.jsonPrimitive.content)
        assertTrue(out.dns()!!.jsonObject()["servers"]!!.jsonArray.isNotEmpty())
        val tun = out.inbounds().first()
        assertEquals("tun", tun.jsonObject()["type"]!!.jsonPrimitive.content)
        assertTrue(tun.jsonObject()["address"]!!.jsonArray.any { it.jsonPrimitive.content.contains("172.19") })
    }

    @Test
    fun `vless reality vision`() {
        val link = "vless://01234567-89ab-cdef-0123-456789abcdef@5.6.7.8:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=somepubkey123&sid=ab12&flow=xtls-rprx-vision&type=tcp#Reality-Node"
        val c = cfg(link)
        assertEquals(Security.REALITY, c.stream.security)
        assertEquals("www.microsoft.com", c.stream.sni)
        assertEquals("xtls-rprx-vision", (c.proxy as ProxyConfig.Vless).flow)
        val out = buildJson(link)
        val tls = out.outbound()["tls"]!!.jsonObject()
        assertTrue(tls["reality"]!!.jsonObject()["public_key"]!!.jsonPrimitive.content.contains("somepubkey"))
        assertEquals("xtls-rprx-vision", out.outbound()["flow"]!!.jsonPrimitive.content)
    }

    @Test
    fun `vless websocket with host`() {
        val link = "vless://01234567-89ab-cdef-0123-456789abcdef@9.9.9.9:443?type=ws&security=tls&path=%2Fmypath&host=cdn.example.com&sni=cdn.example.com#WS"
        val c = cfg(link)
        assertEquals(Transport.WS, c.stream.transport)
        assertEquals("/mypath", c.stream.wsPath)
        assertEquals("cdn.example.com", c.stream.wsHost)
        val out = buildJson(link)
        val tr = out.outbound()["transport"]!!.jsonObject()
        assertEquals("ws", tr["type"]!!.jsonPrimitive.content)
        assertEquals("/mypath", tr["path"]!!.jsonPrimitive.content)
        assertEquals("cdn.example.com", tr["headers"]!!.jsonObject()["Host"]!!.jsonPrimitive.content)
    }

    @Test
    fun `vless grpc`() {
        val link = "vless://01234567-89ab-cdef-0123-456789abcdef@10.0.0.1:443?type=grpc&serviceName=mygrpc&security=tls&sni=sni.example.com#G"
        val c = cfg(link)
        assertEquals(Transport.GRPC, c.stream.transport)
        assertEquals("mygrpc", c.stream.grpcServiceName)
        val tr = buildJson(link).outbound()["transport"]!!.jsonObject()
        assertEquals("grpc", tr["type"]!!.jsonPrimitive.content)
        assertEquals("mygrpc", tr["service_name"]!!.jsonPrimitive.content)
    }

    @Test
    fun `vless reality missing pbk throws`() {
        try {
            parse("vless://01234567-89ab-cdef-0123-456789abcdef@1.1.1.1:443?security=reality#x")
            throw AssertionError("must throw")
        } catch (e: ParseException) {
            assertTrue(e.message!!.contains("pbk"))
        }
    }

    @Test
    fun `xhttp transport gives precise error`() {
        try {
            buildJson("vless://01234567-89ab-cdef-0123-456789abcdef@1.1.1.1:443?type=xhttp&path=/x#X")
            throw AssertionError("must throw")
        } catch (e: ParseException) {
            assertTrue(e.message!!.contains("xhttp"))
        }
    }

    // ---------- VMESS ----------

    @Test
    fun `vmess base64 json`() {
        val obj = """{"v":"2","ps":"Tehran-1","add":"3.3.3.3","port":"8443","id":"01234567-89ab-cdef-0123-456789abcdef","aid":"0","scy":"auto","net":"ws","type":"none","host":"cf.example.com","path":"/ws","tls":"tls","sni":"cf.example.com","fp":"chrome","alpn":"h2,http/1.1"}"""
        val link = "vmess://" + B64.encode(obj.toByteArray(Charsets.UTF_8))
        val c = cfg(link)
        assertEquals(ConfigType.VMESS, c.type)
        assertEquals("3.3.3.3", c.server)
        assertEquals(8443, c.port)
        assertEquals("Tehran-1", c.tag)
        assertEquals(Transport.WS, c.stream.transport)
        assertEquals(Security.TLS, c.stream.security)
        val out = buildJson(link)
        assertEquals("vmess", out.outbound()["type"]!!.jsonPrimitive.content)
        assertEquals("auto", out.outbound()["security"]!!.jsonPrimitive.content)
    }

    @Test
    fun `vmess url style`() {
        val c = cfg("vmess://01234567-89ab-cdef-0123-456789abcdef@4.4.4.4:1234?type=ws&path=/p&host=h.com#VMessURL")
        assertEquals(ConfigType.VMESS, c.type)
        assertEquals("01234567-89ab-cdef-0123-456789abcdef", (c.proxy as ProxyConfig.Vmess).uuid)
        assertEquals(Transport.WS, c.stream.transport)
    }

    // ---------- Trojan ----------

    @Test
    fun `trojan tls ws`() {
        val link = "trojan://str0ngP4ss@6.6.6.6:443?security=tls&sni=example.org&type=ws&path=%2Ftrojan&host=example.org#TRJ"
        val c = cfg(link)
        assertEquals("str0ngP4ss", (c.proxy as ProxyConfig.Trojan).password)
        assertEquals(Security.TLS, c.stream.security)
        assertEquals("example.org", c.stream.sni)
        val out = buildJson(link)
        assertEquals("trojan", out.outbound()["type"]!!.jsonPrimitive.content)
        assertTrue(out.outbound()["tls"]!!.jsonObject()["enabled"]!!.jsonPrimitive.content.toBoolean())
    }

    // ---------- Shadowsocks ----------

    @Test
    fun `ss plain sip002`() {
        val c = cfg("ss://aes-256-gcm:secretpw@7.7.7.7:8388#SS1")
        val p = c.proxy as ProxyConfig.Shadowsocks
        assertEquals("aes-256-gcm", p.method)
        assertEquals("secretpw", p.password)
        val out = buildJson("ss://aes-256-gcm:secretpw@7.7.7.7:8388#SS1")
        assertEquals("shadowsocks", out.outbound()["type"]!!.jsonPrimitive.content)
        assertEquals("aes-256-gcm", out.outbound()["method"]!!.jsonPrimitive.content)
    }

    @Test
    fun `ss whole base64`() {
        val payload = B64.encode("aes-256-gcm:pass1@8.8.4.4:9443".toByteArray(Charsets.UTF_8))
        val c = cfg("ss://$payload#SSb64")
        assertEquals("8.8.4.4", c.server)
        assertEquals("pass1", (c.proxy as ProxyConfig.Shadowsocks).password)
    }

    @Test
    fun `ss obfs plugin`() {
        val link = "ss://YWVzLTI1Ni1nY206cHc@7.7.7.7:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com#SSobfs"
        val c = parse(link)
        val p = c.proxy as ProxyConfig.Shadowsocks
        assertEquals("obfs-local", p.plugin)
        assertEquals("obfs=http;obfs-host=cdn.example.com", p.pluginOpts)
        val out = SingBoxConfigBuilder.build(c)
        assertEquals("obfs-local", out.outbound()["plugin"]!!.jsonPrimitive.content)
        assertEquals("obfs=http;obfs-host=cdn.example.com", out.outbound()["plugin_opts"]!!.jsonPrimitive.content)
    }

    @Test
    fun `ss unsupported cipher throws`() {
        try {
            parse("ss://unknown-cipher:pw@1.1.1.1:443#x")
            throw AssertionError("must throw")
        } catch (e: ParseException) {
            assertTrue(e.message!!.contains("cipher"))
        }
    }

    // ---------- SOCKS / HTTP ----------

    @Test
    fun `socks5 with auth`() {
        val c = cfg("socks5://user:p%40ss@2.2.2.2:1080#SOCKS")
        val p = c.proxy as ProxyConfig.Socks
        assertEquals("user", p.username)
        assertEquals("p@ss", p.password)
        val out = buildJson("socks5://user:p%40ss@2.2.2.2:1080#SOCKS")
        assertEquals("socks", out.outbound()["type"]!!.jsonPrimitive.content)
    }

    @Test
    fun `http proxy`() {
        val c = cfg("http://admin:secret@3.3.3.3:8080#HTTP")
        assertEquals(ConfigType.HTTP, c.type)
        assertEquals(8080, c.port)
    }

    // ---------- Hysteria2 / TUIC ----------

    @Test
    fun `hysteria2 with salamander obfs`() {
        val link = "hysteria2://hypass@11.11.11.11:36712?sni=hy.example.com&insecure=1&obfs=salamander&obfs-password=obfspw&up=50&down=200#HY2"
        val c = cfg(link)
        val p = c.proxy as ProxyConfig.Hysteria2
        assertEquals("hypass", p.password)
        assertEquals("obfspw", p.obfsSalamander)
        assertEquals(200, p.downMbps)
        assertTrue(c.stream.allowInsecure)
        val out = buildJson(link)
        assertEquals("hysteria2", out.outbound()["type"]!!.jsonPrimitive.content)
        assertEquals("salamander", out.outbound()["obfs"]!!.jsonObject()["type"]!!.jsonPrimitive.content)
        assertTrue(out.outbound()["tls"]!!.jsonObject()["insecure"]!!.jsonPrimitive.content.toBoolean())
    }

    @Test
    fun `tuic bbr`() {
        val link = "tuic://01234567-89ab-cdef-0123-456789abcdef:tuicpass@12.12.12.12:443?congestion_control=bbr&alpn=h3&sni=tuic.example.com#TUIC"
        val c = cfg(link)
        val p = c.proxy as ProxyConfig.Tuic
        assertEquals("bbr", p.congestionControl)
        val out = buildJson(link)
        assertEquals("tuic", out.outbound()["type"]!!.jsonPrimitive.content)
        assertEquals("bbr", out.outbound()["congestion_control"]!!.jsonPrimitive.content)
        val alpn = out.outbound()["tls"]!!.jsonObject()["alpn"]!!.jsonArray
        assertEquals("h3", alpn[0].jsonPrimitive.content)
    }

    // ---------- WireGuard ----------

    @Test
    fun `wireguard conf file`() {
        val conf = """
            [Interface]
            PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
            Address = 10.2.0.2/32
            MTU = 1420

            [Peer]
            PublicKey = pRxEYIJv3vupVqgCkhKpYDDzGU0YOraT4GhtJx/8sMk=
            Endpoint = 13.13.13.13:51820
            AllowedIPs = 0.0.0.0/0, ::/0
        """.trimIndent()
        assertTrue(WireguardConfParser.looksLikeConf(conf))
        val c = WireguardConfParser.parse(conf)
        assertEquals(ConfigType.WIREGUARD, c.type)
        assertEquals("13.13.13.13", c.server)
        assertEquals(51820, c.port)
        val out = SingBoxConfigBuilder.build(c)
        val endpoint = out["endpoints"]!!.jsonArray.first().jsonObject()
        assertEquals("wireguard", endpoint["type"]!!.jsonPrimitive.content)
        assertEquals("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", endpoint["private_key"]!!.jsonPrimitive.content)
        assertEquals(51820, endpoint["peers"]!!.jsonArray.first().jsonObject()["port"]!!.jsonPrimitive.content.toInt())
    }

    @Test
    fun `wireguard missing address throws`() {
        val conf = """
            [Interface]
            PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=

            [Peer]
            PublicKey = aKey
            Endpoint = 1.2.3.4:51820
        """.trimIndent()
        try {
            WireguardConfParser.parse(conf)
            throw AssertionError("must throw")
        } catch (e: ParseException) {
            assertTrue(e.message!!.contains("Address"))
        }
    }

    // ---------- subscription ----------

    @Test
    fun `subscription base64 body`() {
        val body = """
            vless://01234567-89ab-cdef-0123-456789abcdef@1.2.3.4:443#A
            trojan://pw@5.5.5.5:443?security=tls#B
            ss://aes-256-gcm:pw@7.7.7.7:8388#C
        """.trimIndent()
        val doc = B64.encode(body.toByteArray(Charsets.UTF_8))
        val list = SubscriptionParser.parseDocument(doc)
        assertEquals(3, list.size)
    }

    @Test
    fun `subscription plain body and usage header`() {
        val body = "vless://01234567-89ab-cdef-0123-456789abcdef@1.2.3.4:443#A\n#junk-line-is-ignored?no\n"
        val list = SubscriptionParser.parseDocument(body)
        assertEquals(1, list.size)
        val usage = SubscriptionParser.parseUsageHeader("upload=1000; download=2000; total=100000; expire=1893456000")
        assertNotNull(usage)
        assertEquals(3000L, usage!!.usedBytes)
        assertEquals(97000L, usage.remainingBytes)
        assertFalse(usage.isExpired)
    }

    @Test
    fun `subscription merge dedup keeps ids`() {
        val existing = LinkParser.parseMany("vless://01234567-89ab-cdef-0123-456789abcdef@1.2.3.4:443#OldName")
        val fresh = LinkParser.parseMany(
            """
            vless://01234567-89ab-cdef-0123-456789abcdef@1.2.3.4:443#NewName
            trojan://pw@5.5.5.5:443?security=tls#B
            vless://01234567-89ab-cdef-0123-456789abcdef@1.2.3.4:443#Dup
            """.trimIndent()
        )
        val result = SubscriptionParser.merge(
            existing.map { 42L to it },
            fresh,
            keepNames = mapOf(existing[0].fingerprint() to "My Kept Name"),
        )
        assertEquals(2, result.merged.size)
        assertEquals(1, result.added)
        assertEquals(0, result.removed)
        assertEquals(42L, result.merged[0].existingId)
        assertEquals("My Kept Name", result.merged[0].name)
    }

    @Test
    fun `subscription garbage fails loudly`() {
        try {
            SubscriptionParser.parseDocument("this-is-not-a-valid-subscription!!!")
            throw AssertionError("must throw")
        } catch (e: Exception) {
            assertNotNull(e.message)
        }
    }

    // ---------- helpers ----------

    private fun JsonObject.outbound(): JsonObject = this["outbounds"]!!.jsonArray
        .map { it.jsonObject() }
        .first { it["tag"]!!.jsonPrimitive.content == "proxy" }

    private fun kotlinx.serialization.json.JsonElement.jsonObject(): JsonObject = this as JsonObject

    private fun JsonObject.inbounds() = this["inbounds"]!!.jsonArray
    private fun JsonObject.dns() = this["dns"]

    @Suppress("unused")
    private fun s(v: Any?) = v?.toString()
}

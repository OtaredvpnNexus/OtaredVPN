package io.otared.core

import io.otared.core.builder.SingBoxConfigBuilder
import io.otared.core.model.ProxyConfig
import io.otared.core.model.Security
import io.otared.core.parser.LinkParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** Parser coverage for the newly supported share-link schemes. */
class LinkParserExtensionsTest {

    @Test
    fun `anytls link parses`() {
        val cfg = LinkParser.parse("anytls://anypass@a1.example.com:443?sni=a1.example.com&insecure=0#AnyTLS%20Node")
        assertTrue(cfg.proxy is ProxyConfig.AnyTls)
        assertEquals("anypass", (cfg.proxy as ProxyConfig.AnyTls).password)
        assertEquals("a1.example.com", cfg.server)
        assertEquals(443, cfg.port)
        assertEquals("AnyTLS Node", cfg.tag)
        assertEquals(Security.TLS, cfg.stream.security)
    }

    @Test
    fun `hysteria1 link parses`() {
        val cfg = LinkParser.parse("hysteria://h1.example.com:443?auth=secret123&upmbps=100&downmbps=500&obfsParam=obfspass&alpn=h3#H1")
        val proxy = cfg.proxy as ProxyConfig.Hysteria1
        assertEquals("secret123", proxy.authString)
        assertEquals(100, proxy.upMbps)
        assertEquals(500, proxy.downMbps)
        assertEquals("obfspass", proxy.obfs)
        assertEquals("H1", cfg.tag)
    }

    @Test
    fun `mux param is honored on vless links`() {
        val cfg = LinkParser.parse("vless://11111111-1111-1111-1111-111111111111@v6.example.com:443?security=tls&type=ws&path=%2Fm&mux=1#MUX")
        assertTrue(cfg.stream.muxEnabled)
        assertEquals("h2mux", cfg.stream.muxProtocol)
    }

    @Test
    fun `xhttp is rejected at config build with a specific message`() {
        val cfg = LinkParser.parse("vless://11111111-1111-1111-1111-111111111111@x.example.com:443?security=tls&type=xhttp&path=%2Fx#XHTTP")
        assertEquals("xhttp", cfg.stream.unsupportedTransport)
        try {
            SingBoxConfigBuilder.build(cfg)
            fail("xhttp must not build")
        } catch (e: io.otared.core.parser.ParseException) {
            assertTrue(e.message!!.contains("xhttp"))
        }
    }

    @Test
    fun `tuic link still parses after model changes`() {
        val cfg = LinkParser.parse("tuic://11111111-1111-1111-1111-111111111111:pass@u1.example.com:443?congestion_control=cubic&alpn=h3#TUIC")
        assertEquals("cubic", (cfg.proxy as ProxyConfig.Tuic).congestionControl)
    }

    @Test
    fun `hysteria2 link unchanged`() {
        val cfg = LinkParser.parse("hy2://h2pass@h2.example.com:443?sni=h2.example.com#HY2")
        assertEquals("h2pass", (cfg.proxy as ProxyConfig.Hysteria2).password)
        assertNull(cfg.stream.wsPath)
    }
}

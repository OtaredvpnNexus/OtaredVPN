package io.otared.core

import io.otared.core.parser.OpenVpn3Compat
import io.otared.core.parser.ParseException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** v2.9.1 — the OpenVPN3 compatibility preprocessor (root-cause fix for
 * "OpenVPN never starts": the raw .ovpn text reaches the OpenVPN 3 core
 * unprocessed, and OpenVPN 2.x-only directives abort config evaluation). */
class OpenVpn3CompatTest {

    private val sample = """
        client
        dev tun
        proto udp
        remote vpn.example.com 1194
        resolv-retry infinite
        auth-nocache
        fragment 1400
        sndbuf 393216
        script-security 2
        ifconfig-nowarn
        route-delay 5
        auth-user-pass
        ca <ca>PLACEHOLDER</ca>
        <ca>
        -----BEGIN CERTIFICATE-----
        sndbufAbCdEf==  ← base64 body line must survive (block safety)
        -----END CERTIFICATE-----
        </ca>
        <tls-auth>
        -----BEGIN OpenVPN Static key V1-----
        keydirection12345678
        -----END OpenVPN Static key V1-----
        </tls-auth>
        key-direction 0
        keepalive 10 60
        reneg-sec 3600
        mssfix 1400
        dhcp-option DNS 1.1.1.1
        data-ciphers AES-256-GCM:AES-128-GCM
        verify-x509-name vpn.example.com name
        redirect-gateway def1
        fragment2NotARealDirective
    """.trimIndent()

    @Test
    fun `strips OpenVPN2-only directives and records them`() {
        val r = OpenVpn3Compat.preprocess(sample, injectFullTunnel = true, fallbackDns = "1.1.1.1")
        val dropped = r.dropped
        // v112 SYNC: the v110 STRIP list (device-proven) drops daemon/kernel
        // 2.x machinery; tolerated no-ops (auth-nocache, sndbuf, resolv-retry,
        // ifconfig-nowarn, route-delay) SURVIVE — the ovpn3 core accepts them
        // and the ovpn3-minimal whitelist governs what the core finally sees.
        assertTrue(dropped.contains("fragment"))
        assertTrue(dropped.contains("script-security"))
        assertTrue(dropped.contains("data-ciphers"))
        assertEquals(3, dropped.size)
        val out = r.text
        assertFalse(out.contains("fragment 1400"))
        assertFalse(out.contains("script-security 2"))
        assertFalse(out.contains("data-ciphers "))
        // data-ciphers without explicit cipher must be safely adapted to a strong cipher
        assertTrue(out.contains("cipher AES-256-GCM"))
        // tolerated directives survive
        assertTrue(out.contains("auth-nocache"))
        assertTrue(out.contains("sndbuf 393216"))
        assertTrue(out.contains("resolv-retry infinite"))
        assertTrue(out.contains("ifconfig-nowarn"))
        assertTrue(out.contains("route-delay 5"))
        // supported directives survive
        assertTrue(out.contains("keepalive 10 60"))
        assertTrue(out.contains("reneg-sec 3600"))
        assertTrue(out.contains("mssfix 1400"))
        assertTrue(out.contains("dhcp-option DNS 1.1.1.1"))
        assertTrue(out.contains("key-direction 0"))
        assertTrue(out.contains("<tls-auth>"))
        assertTrue(out.contains("redirect-gateway def1"))
        assertTrue(out.contains("auth-user-pass"))
        // a directive-like token as part of another directive is not stripped
        assertTrue(out.contains("fragment2NotARealDirective"))
    }

    @Test
    fun `never touches content inside inline blocks`() {
        val r = OpenVpn3Compat.preprocess(sample, injectFullTunnel = true, fallbackDns = "1.1.1.1")
        assertTrue("base64-like line inside <ca> must survive", r.text.contains("sndbufAbCdEf=="))
        assertTrue(r.text.contains("keydirection12345678"))
    }

    @Test
    fun `resolv-retry survives compat (the minimal builder emits it itself)`() {
        val r = OpenVpn3Compat.preprocess(sample, injectFullTunnel = true, fallbackDns = "1.1.1.1")
        assertTrue(r.text.contains("resolv-retry infinite"))
    }

    @Test
    fun `tap and pkcs12 fail honestly`() {
        try {
            OpenVpn3Compat.validate("dev tap\nremote x 1194")
            org.junit.Assert.fail("expected ParseException")
        } catch (e: ParseException) {
            assertTrue(e.message!!.contains("TAP"))
        }
        try {
            OpenVpn3Compat.validate("<pkcs12>\nabc\n</pkcs12>")
            org.junit.Assert.fail("expected ParseException")
        } catch (e: ParseException) {
            assertTrue(e.message!!.contains("PKCS#12"))
        }
    }

    @Test
    fun `clean profiles pass through untouched when injection is off`() {
        val clean = "client\ndev tun\nremote vpn.example.com 1194 udp\n<ca>\nP\n</ca>\nkeepalive 10 60\n"
        val r = OpenVpn3Compat.preprocess(clean, injectFullTunnel = false, fallbackDns = "1.1.1.1")
        assertEquals(emptyList<String>(), r.dropped)
        assertEquals(emptyList<String>(), r.added)
        assertEquals(clean, r.text)
    }

    // ---- v2.9.16: full-tunnel + DNS injection (device-proven
    // "connected but no internet" causes) ----

    @Test
    fun `full-tunnel injection adds redirect-gateway and DNS when missing`() {
        val clean = "client\ndev tun\nremote vpn.example.com 1194 udp\n<ca>\nP\n</ca>\n"
        val r = OpenVpn3Compat.preprocess(clean, injectFullTunnel = true, fallbackDns = "1.1.1.1")
        // v112 SYNC: injection APPENDS to the profile body (the body itself is
        // untouched, defaults ride after it)
        assertTrue(r.text.contains("\nredirect-gateway def1"))
        assertTrue(r.text.contains("\ndhcp-option DNS 1.1.1.1"))
        assertEquals(listOf("redirect-gateway def1", "dhcp-option DNS 1.1.1.1"), r.added)
        assertTrue(r.text.contains("remote vpn.example.com 1194 udp"))
    }

    @Test
    fun `no injection when the profile already carries redirect-gateway and DNS`() {
        val withDefaults = "client\ndev tun\nremote vpn.example.com 1194 udp\n" +
            "redirect-gateway def1\ndhcp-option DNS 10.8.0.1\n"
        val r = OpenVpn3Compat.preprocess(withDefaults, injectFullTunnel = true, fallbackDns = "1.1.1.1")
        assertTrue(r.added.isEmpty())
        assertFalse(r.text.contains("dhcp-option DNS 1.1.1.1"))
        assertEquals(1, Regex("(?m)^redirect-gateway").findAll(r.text).count())
    }

    @Test
    fun `redirect-gateway present only adds DNS`() {
        val withRg = "client\ndev tun\nremote vpn.example.com 1194 udp\nredirect-gateway def1\n"
        val r = OpenVpn3Compat.preprocess(withRg, injectFullTunnel = true, fallbackDns = "9.9.9.9")
        assertEquals(listOf("dhcp-option DNS 9.9.9.9"), r.added)
        assertTrue(r.text.contains("redirect-gateway def1"))
    }

    @Test
    fun `injection is explicit and never fooled by block bodies`() {
        val clean = "client\ndev tun\nremote vpn.example.com 1194 udp\n<ca>\nP\n</ca>\n"
        val off = OpenVpn3Compat.preprocess(clean, injectFullTunnel = false, fallbackDns = "1.1.1.1")
        assertTrue(off.added.isEmpty())
        assertFalse(off.text.contains("redirect-gateway"))
        // even with injection on, a default-route-looking line inside a block
        // (impossible in base64, but pinned anyway) must not suppress the add
        val blocked = "client\ndev tun\nremote vpn.example.com 1194 udp\n<tls-auth>\nroute 0.0.0.0 guard\n</tls-auth>\n"
        val r2 = OpenVpn3Compat.preprocess(blocked, injectFullTunnel = true, fallbackDns = "1.1.1.1")
        assertTrue("block content must not count as a default route", r2.added.contains("redirect-gateway def1"))
        // injected defaults ride AFTER the body (v112 append semantics)
        assertTrue(r2.text.contains("\nredirect-gateway def1"))
        assertTrue(r2.text.contains("client"))
    }

    // ---- v112: inline PKCS#12 bundles fail validation too ----

    @Test
    fun `strips unsupported persist-tun, persist-key, data-ciphers and adapts cipher safely`() {
        val raw = """
            client
            dev tun
            remote vpn.example.com 1194 udp
            persist-key
            persist-tun
            data-ciphers BF-CBC:AES-256-GCM:AES-128-GCM
            data-ciphers-fallback BF-CBC
            <ca>
            -----BEGIN CERTIFICATE-----
            MIIB
            -----END CERTIFICATE-----
            </ca>
        """.trimIndent()
        val r = OpenVpn3Compat.preprocess(raw, injectFullTunnel = false)
        assertFalse(r.text.contains("persist-key"))
        assertFalse(r.text.contains("persist-tun"))
        assertFalse(r.text.contains("data-ciphers"))
        assertFalse(r.text.contains("data-ciphers-fallback"))
        assertTrue(r.text.contains("cipher AES-256-GCM"))
        assertFalse("weak cipher BF-CBC must never be selected", r.text.contains("BF-CBC"))
        assertTrue(r.dropped.containsAll(listOf("persist-key", "persist-tun", "data-ciphers", "data-ciphers-fallback")))
        assertTrue(r.notes.isNotEmpty())
    }

    @Test
    fun `inline pkcs12 block fails validation`() {
        try {
            OpenVpn3Compat.validate("client\ndev tun\nremote x 1194\n<pkcs12>\nabc\n</pkcs12>")
            org.junit.Assert.fail("expected ParseException")
        } catch (e: ParseException) {
            assertTrue(e.message!!.contains("PKCS#12"))
        }
    }
}

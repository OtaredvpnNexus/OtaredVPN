package io.otared.vpn

import io.otared.vpn.traffic.TrafficAnalyzer
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v139 (user report): the traffic card displayed the TUN address (172.19.0.1)
 * as the public IPv4 and empty Country/ISP rows. These tests pin the
 * reserved-range validators that make such fake data unrepresentable — the
 * card can only show a global IP, its real geo, or "—".
 */
class TrafficIpValidationTest {

    @Test
    fun `tun and reserved v4 addresses are rejected`() {
        // the exact value the user reported — the sing-box TUN address
        assertFalse(TrafficAnalyzer.isGlobalV4("172.19.0.1"))
        assertFalse(TrafficAnalyzer.isGlobalV4("10.0.0.1"))
        assertFalse(TrafficAnalyzer.isGlobalV4("192.168.1.1"))
        assertFalse(TrafficAnalyzer.isGlobalV4("127.0.0.1"))
        assertFalse(TrafficAnalyzer.isGlobalV4("100.64.0.1")) // CGNAT
        assertFalse(TrafficAnalyzer.isGlobalV4("169.254.10.10")) // link-local
        assertFalse(TrafficAnalyzer.isGlobalV4("224.0.0.1")) // multicast
        assertFalse(TrafficAnalyzer.isGlobalV4("0.1.2.3")) // this-network
        assertFalse(TrafficAnalyzer.isGlobalV4("999.1.1.1"))
        assertFalse(TrafficAnalyzer.isGlobalV4("not-an-ip"))
        assertFalse(TrafficAnalyzer.isGlobalV4(""))
    }

    @Test
    fun `global v4 addresses are accepted`() {
        assertTrue(TrafficAnalyzer.isGlobalV4("91.239.211.74")) // exit IP from the user's own engine log
        assertTrue(TrafficAnalyzer.isGlobalV4("8.8.8.8"))
        assertTrue(TrafficAnalyzer.isGlobalV4("1.1.1.1"))
        // 172.15.x and 172.32.x sit OUTSIDE the RFC1918 private range (16..31)
        assertTrue(TrafficAnalyzer.isGlobalV4("172.15.255.255"))
        assertTrue(TrafficAnalyzer.isGlobalV4("172.32.0.1"))
        assertTrue(TrafficAnalyzer.isGlobalV4("100.63.255.255")) // below CGNAT pool
        assertTrue(TrafficAnalyzer.isGlobalV4("100.128.0.1")) // above CGNAT pool
    }

    @Test
    fun `tun and reserved v6 addresses are rejected`() {
        // the sing-box TUN ULA address seen in the user's core log
        assertFalse(TrafficAnalyzer.isGlobalV6("fdfe:dcba:9876::1"))
        assertFalse(TrafficAnalyzer.isGlobalV6("::1"))
        assertFalse(TrafficAnalyzer.isGlobalV6("fe80::1"))
        assertFalse(TrafficAnalyzer.isGlobalV6("ff02::1")) // multicast
        assertFalse(TrafficAnalyzer.isGlobalV6("nope"))
    }

    @Test
    fun `global v6 addresses are accepted`() {
        assertTrue(TrafficAnalyzer.isGlobalV6("2606:4700:4700::1111"))
        assertTrue(TrafficAnalyzer.isGlobalV6("2001:db8::1"))
    }

    @Test
    fun `geo lookup of a reserved address is refused without any network call`() {
        // the guard fires before any I/O — the exact path that once produced
        // garbage Country/ISP rows for the TUN address
        assertNull(TrafficAnalyzer.fetchIpInfo("172.19.0.1"))
        assertNull(TrafficAnalyzer.fetchIpInfo("fdfe:dcba:9876::1"))
        assertNull(TrafficAnalyzer.fetchIpInfo(""))
    }
}

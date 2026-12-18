package io.otared.core

import io.otared.core.builder.EngineSettings
import io.otared.core.builder.SingBoxConfigBuilder
import io.otared.core.model.ConfigType
import io.otared.core.model.ProxyConfig
import io.otared.core.model.ServerConfig
import io.otared.core.parser.OpenVpnConfParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * v114 (brief item 2) + v142 DEVICE-PROVEN COMPLETION: sing-tun's system/
 * mixed stack needs a SECOND address inside the first IPv4 prefix of the TUN
 * ("need one more IPv4 address in first prefix for system stack"). The exact
 * upstream rule (sing-tun stack.go:85, source-verified) is
 * HasNextAddress(prefix, 1) = prefix.Contains(prefix.Addr().Next()) — the
 * address must NOT be the LAST address of its prefix. The code141 device log
 * broke on exactly that: profile address 172.17.1.247 widened to /30 sits at
 * the END of the 172.17.1.244/30 block (.244-.247), so .247.Next() = .248
 * falls OUTSIDE and the upgraded libbox aborts the WG session. The IP ITSELF
 * (the inner packet source the server's cryptokey routing accepts) stays
 * byte-identical; only the prefix widens, minimally, so the address AND its
 * Next() both fit.
 */
class TunPrefixNormalizationTest {

    @Test
    fun wg32IsWidenedTo30KeepingTheIp() {
        assertEquals("10.66.66.2/30", SingBoxConfigBuilder.normalizeTunPrefix("10.66.66.2/32"))
    }

    @Test
    fun bareIpGetsAPrefix() {
        assertEquals("10.8.0.2/30", SingBoxConfigBuilder.normalizeTunPrefix("10.8.0.2"))
    }

    @Test
    fun theCode141DeviceCaseWidensPastTheBlockEnd() {
        // .247 is the LAST address of a /30 — /30 does NOT contain .248, so
        // the widening must go to /28 (172.17.1.240/28 = .240-.255).
        assertEquals("172.17.1.247/28", SingBoxConfigBuilder.normalizeTunPrefix("172.17.1.247/32"))
        // an already-widened-but-unsatisfiable /30 input is fixed the same way
        assertEquals("172.17.1.247/28", SingBoxConfigBuilder.normalizeTunPrefix("172.17.1.247/30"))
        // the last usable /30 address: .246.Next() = .247 IS inside .244/30
        assertEquals("172.17.1.246/30", SingBoxConfigBuilder.normalizeTunPrefix("172.17.1.246/32"))
        // a /32 ending at .255: /30/.29/.28 ranges end at/before .255, and
        // .255.Next() = 10.8.1.0 crosses the /16 boundary — /23 (10.8.0.0/23
        // = 10.8.0.0-10.8.1.255) is the first prefix containing both
        assertEquals("10.8.0.255/23", SingBoxConfigBuilder.normalizeTunPrefix("10.8.0.255/32"))
        // the sing-tun rule predicate itself: /30 at .247 fails, /28 passes
        val bytes247 = byteArrayOf(172.toByte(), 17, 1, 247.toByte())
        assertFalse(SingBoxConfigBuilder.tunPrefixHasNextAddress(30, bytes247))
        assertTrue(SingBoxConfigBuilder.tunPrefixHasNextAddress(28, bytes247))
    }

    @Test
    fun widerPrefixesPassThroughUnchanged() {
        assertEquals("10.8.0.2/24", SingBoxConfigBuilder.normalizeTunPrefix("10.8.0.2/24"))
        assertEquals("10.8.0.2/30", SingBoxConfigBuilder.normalizeTunPrefix("10.8.0.2/30"))
        // /31 collapses to /30 — the v115-proven baseline output
        assertEquals("10.8.0.2/30", SingBoxConfigBuilder.normalizeTunPrefix("10.8.0.2/31"))
    }

    @Test
    fun ipv6SingleAddressIsWidenedTo126() {
        assertEquals("fdfe:dcba:9876::1/126", SingBoxConfigBuilder.normalizeTunPrefix("fdfe:dcba:9876::1/128"))
        assertEquals("fdfe:dcba:9876::1/126", SingBoxConfigBuilder.normalizeTunPrefix("fdfe:dcba:9876::1/126"))
    }

    @Test
    fun garbagePassesThroughUnchanged() {
        assertEquals("not-an-ip", SingBoxConfigBuilder.normalizeTunPrefix("not-an-ip"))
        assertEquals("", SingBoxConfigBuilder.normalizeTunPrefix(""))
    }

    @Test
    fun wgConfigTunInboundCarriesNormalizedAddress() {
        val wg = ServerConfig(
            ConfigType.WIREGUARD, "wg.example.com", 443,
            ProxyConfig.Wireguard(
                privateKey = "6AmM3RUrQwqnOJKkXUmbUKXmMkQYPZCDFppr+DYJc1U=",
                peerPublicKey = "cWlPbF1cRTnLpHCRF1JM4rCIjxJUfiSZvGtxB8yLrXs=",
                peerEndpoint = "198.51.100.10:443",
                addresses = listOf("10.66.66.2/32"),
                allowedIps = listOf("0.0.0.0/0"),
            ),
        )
        val json = SingBoxConfigBuilder.build(wg, EngineSettings(dnsStrategy = "prefer_ipv4"))
        // the TUN inbound's address list must carry the /30 form (system-stack
        // requirement) and never the /32 form; the wireguard ENDPOINT keeps
        // the profile's own /32 (the v112 data-plane contract — the inner
        // packet source must stay exactly the profile address).
        val tunAddrs = (json["inbounds"]!!.let { it as kotlinx.serialization.json.JsonArray })
            .first().let { it as kotlinx.serialization.json.JsonObject }["address"]!!
            .let { it as kotlinx.serialization.json.JsonArray }
            .map { (it as kotlinx.serialization.json.JsonPrimitive).content }
        assertTrue("tun inbound must carry 10.66.66.2/30, got $tunAddrs", tunAddrs.contains("10.66.66.2/30"))
        assertFalse("tun inbound must NOT carry the /32 form", tunAddrs.contains("10.66.66.2/32"))
        // the endpoint address keeps the profile's own value
        val endpointAddrs = (json["endpoints"]!!.let { it as kotlinx.serialization.json.JsonArray })
            .first().let { it as kotlinx.serialization.json.JsonObject }["address"]!!
            .let { it as kotlinx.serialization.json.JsonArray }
            .map { (it as kotlinx.serialization.json.JsonPrimitive).content }
        assertTrue(endpointAddrs.contains("10.66.66.2/32"))
    }

    @Test
    fun everyTunAddressSatisfiesTheSingTunHasNextAddressContract() {
        // strict-restoration Stage-3 pin (code143): the tunnel-inbound must
        // satisfy sing-tun's HasNextAddress(Addr().Next() ∈ prefix) for EVERY
        // address — not only the first — while each IP stays byte-identical
        // (the v112 data-plane contract). The code135 libbox upgrade enforced
        // this on all entries; the code141 device log died on the SECOND-order
        // case (.247 at a /30 block end).
        val wg = ServerConfig(
            ConfigType.WIREGUARD, "wg.example.com", 443,
            ProxyConfig.Wireguard(
                privateKey = "6AmM3RUrQwqnOJKkXUmbUKXmMkQYPZCDFppr+DYJc1U=",
                peerPublicKey = "cWlPbF1cRTnLpHCRF1JM4rCIjxJUfiSZvGtxB8yLrXs=",
                peerEndpoint = "198.51.100.10:443",
                addresses = listOf("172.17.1.247/32", "10.8.0.255/32", "fdfe:dcba:9876::1/128"),
                allowedIps = listOf("0.0.0.0/0"),
            ),
        )
        val json = SingBoxConfigBuilder.build(wg, EngineSettings(dnsStrategy = "prefer_ipv4"))
        val tunAddrs = (json["inbounds"]!!.let { it as kotlinx.serialization.json.JsonArray })
            .first().let { it as kotlinx.serialization.json.JsonObject }["address"]!!
            .let { it as kotlinx.serialization.json.JsonArray }
            .map { (it as kotlinx.serialization.json.JsonPrimitive).content }
        val inputIps = setOf("172.17.1.247", "10.8.0.255", "fdfe:dcba:9876::1")
        assertTrue("expected the profile's addresses in the tun-in, got $tunAddrs", tunAddrs.size >= 2)
        tunAddrs.forEach { entry ->
            val ip = entry.substringBefore('/')
            val bits = entry.substringAfter('/').toInt()
            val bytes = java.net.InetAddress.getByName(ip).address
            assertTrue(
                "tun address $entry must satisfy sing-tun HasNextAddress (Next() inside the prefix)",
                SingBoxConfigBuilder.tunPrefixHasNextAddress(bits, bytes),
            )
            assertTrue("tun address IP must stay byte-identical ($entry)", ip in inputIps)
        }
    }
}

/**
 * v114 (brief item 8): the plaintext credentials file is GONE. The core never
 * read it (the AAR hook provides credentials from the base64 markers), the
 * old writer produced the device error
 * "/data/user/0/io.otared.vpn/files/ovpn/ovpn-creds: open failed: EACCES"
 * on every SECOND connect (the file was written then made owner-unwritable),
 * and plaintext credentials on disk violate the security rules. The directive
 * now points at /dev/null.
 */
class OpenVpnCredsDirectiveTest {

    @get:Rule
    val tmp = TemporaryFolder()

    @Test
    fun noCredentialsFileIsCreated() {
        val credsDir: File = tmp.newFolder("ovpn")
        val config = "client\nremote s.example.com 1194\nauth-user-pass\n<ca>\nDEAD\n</ca>\n"
        OpenVpnConfParser.withCredentials(config, "otaredsatar", "secret-pass", credsDir)
        // the EACCES path cannot happen — there is nothing to open
        assertEquals(0, credsDir.listFiles()?.size ?: 0)
        assertFalse(File(credsDir, "ovpn-creds").exists())
    }

    @Test
    fun directiveIsRewrittenToDevNull() {
        val config = "client\nremote s.example.com 1194\nauth-user-pass\n"
        val out = OpenVpnConfParser.withCredentials(config, "u", "p", tmp.newFolder())
        assertTrue(out.contains("auth-user-pass /dev/null"))
        assertFalse(out.contains("files/ovpn"))
    }

    @Test
    fun directivelessConfigStillGetsTheDirectiveAppended() {
        val config = "client\nremote s.example.com 1194\n<ca>\nDEAD\n</ca>\n"
        val out = OpenVpnConfParser.withCredentials(config, "u", "p", tmp.newFolder())
        assertTrue(out.contains("\nauth-user-pass /dev/null"))
    }

    @Test
    fun base64MarkersStillRideTheConfig() {
        val out = OpenVpnConfParser.withCredentials("client\nauth-user-pass\n", "otaredsatar", "secret-pass", tmp.newFolder())
        assertTrue(out.contains("#otared-user: "))
        assertTrue(out.contains("#otared-pass: "))
        // the plaintext secrets must NOT appear outside the markers
        val markerLines = out.lineSequence().filter { it.startsWith("#otared-") }.toList()
        markerLines.forEach { assertFalse(it.contains("otaredsatar")) }
    }

    @Test
    fun hasAuthUserPassDetectsTheDirective() {
        assertTrue(OpenVpnConfParser.hasAuthUserPass("client\n  auth-user-pass\n"))
        assertFalse(OpenVpnConfParser.hasAuthUserPass("client\nremote a 1194\n"))
    }
}

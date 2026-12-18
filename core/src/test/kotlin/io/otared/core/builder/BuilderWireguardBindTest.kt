package io.otared.core.builder

import io.otared.core.parser.WireguardConfParser
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

/**
 * v148 CODE147 regression guard for the WireGuard handshake egress path.
 *
 * The wireguard endpoint socket has NO platform protect() fallback inside the
 * bundled sing-box core (raw bind only — the v109/v148 history), so the
 * handshake's only exit is the explicit bind_interface. These tests lock the
 * builder's contract:
 *  1. a non-blank EngineSettings.bindInterfaceName reaches the endpoint JSON
 *     verbatim (the engine resolves it from the PHYSICAL network, VPN
 *     excluded — a stale tun name would loop the handshake into our own
 *     tunnel, exactly the code146 device-log failure);
 *  2. a blank name emits NO bind_interface key at all (the endpoint then
 *     rides the default route — never a fabricated empty bind).
 */
class BuilderWireguardBindTest {

    private fun conf(): String = """
        [Interface]
        Address = 10.7.0.2/32
        PrivateKey = ODBkOGJhZjA4OGQ4YmFmMDhkOGJhZjA4OGQ4YmFmMDg=

        [Peer]
        Endpoint = s107dl.andromobile.online:443
        PublicKey = NDU3YmI4ZDQ0NTdiYjhkNDQ1N2JiOGQ0NDU3YmI4ZDQ=
        AllowedIPs = 0.0.0.0/0
    """.trimIndent()

    private fun wgEndpoint(bindInterfaceName: String?): JsonObject {
        val json = SingBoxConfigBuilder.build(
            WireguardConfParser.parse(conf()),
            if (bindInterfaceName != null) EngineSettings(bindInterfaceName = bindInterfaceName) else EngineSettings(),
        )
        val endpoints = json["endpoints"]?.jsonArray
            ?: error("endpoints array missing — the wireguard endpoint schema changed")
        return endpoints.first() as JsonObject
    }

    @Test
    fun `physical bind name reaches the wireguard endpoint verbatim`() {
        val endpoint = wgEndpoint("wlan0")
        assertEquals("wlan0", endpoint["bind_interface"]?.jsonPrimitive?.content)
    }

    @Test
    fun `blank bind name emits no bind_interface key`() {
        val endpoint = wgEndpoint(null)
        assertFalse("an empty bind_interface key would corrupt the endpoint dialer", endpoint.containsKey("bind_interface"))
    }
}

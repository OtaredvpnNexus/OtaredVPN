package io.otared.vpn.engine

import io.otared.core.builder.EngineSettings
import io.otared.core.builder.SingBoxConfigBuilder
import io.otared.core.parser.WireguardConfParser
import io.otared.vpn.engine.trade.KillSwitchManager
import io.otared.vpn.engine.trade.TradeModeEngine
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v156 regression suite pinning every root cause proven from the Dec 17, 2026
 * Xiaomi 2312DRA50G (Android 16, SDK 36) device log:
 *  1. WireGuard bind_interface omitted on Android so VpnService.protect(fd) runs.
 *  2. DefaultNetworkMonitor resolves positive interface index without /sys/class/net.
 *  3. KillSwitchManager.cancelPending() aborts queued delayed blackhole engagement.
 *  4. TradeModeEngine never counts initial STARTING/VERIFYING or WireGuard as tunnel drop.
 *  5. OpenVpnEngine stays idle on stale CONNECTING events and reports isSessionLive() == false.
 *  6. ConnectionCoordinator toggle invariants for instant cancel-during-connecting.
 */
class FullRepairRegressionTest {

    @Test
    fun `DefaultNetworkMonitor resolves positive ifindex via POSIX without sysfs`() {
        assertNull(DefaultNetworkMonitor.resolveInterfaceIndex(""))
        assertNull(DefaultNetworkMonitor.resolveInterfaceIndex("nonexistent_otared_iface_999"))
        val realIface = java.net.NetworkInterface.getNetworkInterfaces()
            ?.toList()
            ?.firstOrNull { it.name.isNotBlank() && it.index > 0 }
        if (realIface != null) {
            val resolved = DefaultNetworkMonitor.resolveInterfaceIndex(realIface.name)
            assertNotNull("real host interface ${realIface.name} must resolve to positive index", resolved)
            assertEquals(realIface.index, resolved)
        }
    }

    @Test
    fun `WireGuard sing-box config with empty bindInterfaceName omits bind_interface and keeps auto_detect_interface`() {
        val sampleWg = """
            [Interface]
            PrivateKey = cGFzc3dvcmRfcHJpdmF0ZV9rZXlfMzJfYnl0ZXNfMDA=
            Address = 172.17.1.153/32
            DNS = 1.1.1.1
            MTU = 1420

            [Peer]
            PublicKey = cGFzc3dvcmRfcHVibGljX2tleV8zMl9ieXRlc18wMDA=
            Endpoint = 81.28.254.71:443
            AllowedIPs = 0.0.0.0/0
        """.trimIndent()
        val parsed = WireguardConfParser.parse(sampleWg)
        val settings = EngineSettings(
            mtu = EngineSettings.effectiveMtu(isWireguard = true, 9000),
            bindInterfaceName = "",
        )
        val built = SingBoxConfigBuilder.build(parsed, settings)
        val endpoints = built["endpoints"] as JsonArray
        val wgEp = endpoints.first() as JsonObject
        assertFalse(
            "bind_interface must be omitted on non-root Android so sing-box calls AutoDetectInterfaceControl -> VpnService.protect(fd)",
            wgEp.containsKey("bind_interface"),
        )
        val route = built["route"] as JsonObject
        assertEquals(JsonPrimitive(true), route["auto_detect_interface"])
        assertEquals(1420, settings.mtu)
    }

    @Test
    fun `KillSwitchManager cancelPending invalidates queued engage immediately`() {
        val captured = KillSwitchManager.currentGeneration()
        assertTrue(
            KillSwitchManager.shouldStartKillSwitch(
                capturedGen = captured,
                currentGen = KillSwitchManager.currentGeneration(),
                userWantsConnected = true,
                tradeEnabled = true,
                killSwitchArmed = true,
                lastSessionWasWg = false,
                activeEngine = "SINGBOX",
            ),
        )
        KillSwitchManager.cancelPending("unit test user disconnect")
        assertFalse(
            "cancelPending must block delayed kill-switch start",
            KillSwitchManager.shouldStartKillSwitch(
                capturedGen = captured,
                currentGen = KillSwitchManager.currentGeneration(),
                userWantsConnected = true,
                tradeEnabled = true,
                killSwitchArmed = true,
                lastSessionWasWg = false,
                activeEngine = "SINGBOX",
            ),
        )
    }

    @Test
    fun `KillSwitchManager never starts after user disconnect or for WireGuard or OpenVPN`() {
        val gen = KillSwitchManager.currentGeneration()
        assertFalse(
            "must never start when userWantsConnected is false",
            KillSwitchManager.shouldStartKillSwitch(gen, gen, false, true, true, false, "SINGBOX"),
        )
        assertFalse(
            "must never start when lastSessionWasWg is true",
            KillSwitchManager.shouldStartKillSwitch(gen, gen, true, true, true, true, null),
        )
        assertFalse(
            "must never start for WireGuard",
            KillSwitchManager.shouldStartKillSwitch(gen, gen, true, true, true, false, "WIREGUARD"),
        )
        assertFalse(
            "must never start for OpenVPN",
            KillSwitchManager.shouldStartKillSwitch(gen, gen, true, true, true, false, "OPENVPN"),
        )
        assertFalse(
            "must never start when Trade Mode is disabled",
            KillSwitchManager.shouldStartKillSwitch(gen, gen, true, false, true, false, "SINGBOX"),
        )
    }

    @Test
    fun `TradeModeEngine does not count initial STARTING or VERIFYING or WireGuard as tunnel drop`() {
        assertFalse(
            "initial STARTING before ever connecting must NOT count as a drop",
            TradeModeEngine.shouldCountTunnelDrop(
                tunnelUp = false,
                killSwitchActive = false,
                userWantsConnected = true,
                everConnected = false,
                serviceStatus = ServiceStatus.STARTING,
                lastSessionWasWg = false,
            ),
        )
        assertFalse(
            "initial VERIFYING before ever connecting must NOT count as a drop",
            TradeModeEngine.shouldCountTunnelDrop(
                tunnelUp = false,
                killSwitchActive = false,
                userWantsConnected = true,
                everConnected = false,
                serviceStatus = ServiceStatus.VERIFYING,
                lastSessionWasWg = false,
            ),
        )
        assertFalse(
            "WireGuard session must NOT trigger sing-box kill-switch drop counter",
            TradeModeEngine.shouldCountTunnelDrop(
                tunnelUp = false,
                killSwitchActive = false,
                userWantsConnected = true,
                everConnected = true,
                serviceStatus = ServiceStatus.STOPPED,
                lastSessionWasWg = true,
            ),
        )
        assertTrue(
            "established sing-box session that unexpectedly drops MUST count",
            TradeModeEngine.shouldCountTunnelDrop(
                tunnelUp = false,
                killSwitchActive = false,
                userWantsConnected = true,
                everConnected = true,
                serviceStatus = ServiceStatus.STOPPED,
                lastSessionWasWg = false,
            ),
        )
    }

    @Test
    fun `OpenVpnEngine reports not live when idle and ConnectionCoordinator allows cancel while STARTING`() {
        assertFalse("idle OpenVpnEngine must report isSessionLive == false", OpenVpnEngine.isSessionLive())
        assertEquals(
            ConnectionCoordinator.ToggleAction.STOP,
            ConnectionCoordinator.decidePrimaryToggle(ConnectionCoordinator.EngineStatus.STARTING),
        )
        assertEquals(
            ConnectionCoordinator.ToggleAction.STOP,
            ConnectionCoordinator.decidePrimaryToggle(ConnectionCoordinator.EngineStatus.STARTED),
        )
        assertEquals(
            ConnectionCoordinator.ToggleAction.IGNORE,
            ConnectionCoordinator.decidePrimaryToggle(ConnectionCoordinator.EngineStatus.STOPPING),
        )
        assertEquals(
            ConnectionCoordinator.ToggleAction.START,
            ConnectionCoordinator.decidePrimaryToggle(ConnectionCoordinator.EngineStatus.STOPPED),
        )
    }
}

package io.otared.vpn.engine

import io.otared.core.engine.EngineId
import io.otared.core.engine.EngineRegistry
import io.otared.core.engine.ValidationOutcome
import io.otared.core.model.ConnectionPhase
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Connectivity-parity audit (Phase 3): adapter tests. The mapping functions
 * are pure (no engine singleton access) so they run on the plain JVM; the
 * registry wiring and validate-delegation are exercised without touching
 * Android.
 */
class EngineAdaptersTest {

    private val vlessLink =
        "vless://11111111-2222-3333-4444-555555555555@srv.example.com:443?type=ws&security=tls#node1"

    @Before fun clean() = EngineRegistry.clear()

    // ---------- phase mapping: exhaustive over every engine state ----------

    @Test
    fun `service status maps exhaustively`() {
        assertEquals(ConnectionPhase.DISCONNECTED, mapServiceStatusToPhase(ServiceStatus.STOPPED))
        assertEquals(ConnectionPhase.CONNECTING, mapServiceStatusToPhase(ServiceStatus.STARTING))
        assertEquals(ConnectionPhase.VERIFYING_CONNECTION, mapServiceStatusToPhase(ServiceStatus.VERIFYING))
        assertEquals(ConnectionPhase.CONNECTED, mapServiceStatusToPhase(ServiceStatus.STARTED))
        assertEquals(ConnectionPhase.DISCONNECTING, mapServiceStatusToPhase(ServiceStatus.STOPPING))
        assertEquals(ConnectionPhase.RECONNECTING, mapServiceStatusToPhase(ServiceStatus.RECONNECTING))
    }

    @Test
    fun `openvpn state maps exhaustively`() {
        assertEquals(ConnectionPhase.DISCONNECTED, mapOvpnStateToPhase(OvpnState.DISCONNECTED))
        assertEquals(ConnectionPhase.PREPARING, mapOvpnStateToPhase(OvpnState.PREPARING))
        assertEquals(ConnectionPhase.CONNECTING, mapOvpnStateToPhase(OvpnState.CONNECTING))
        assertEquals(ConnectionPhase.AUTHENTICATING, mapOvpnStateToPhase(OvpnState.AUTHENTICATING))
        assertEquals(ConnectionPhase.ESTABLISHING_TUNNEL, mapOvpnStateToPhase(OvpnState.ESTABLISHING_TUNNEL))
        assertEquals(ConnectionPhase.VERIFYING_CONNECTION, mapOvpnStateToPhase(OvpnState.VERIFYING_CONNECTION))
        assertEquals(ConnectionPhase.CONNECTED, mapOvpnStateToPhase(OvpnState.CONNECTED))
        assertEquals(ConnectionPhase.DISCONNECTING, mapOvpnStateToPhase(OvpnState.DISCONNECTING))
        assertEquals(ConnectionPhase.ERROR, mapOvpnStateToPhase(OvpnState.ERROR))
        assertEquals(ConnectionPhase.ERROR, mapOvpnStateToPhase(OvpnState.PERMISSION_NOT_GRANTED))
    }

    @Test
    fun `wireguard state maps exhaustively`() {
        assertEquals(ConnectionPhase.DISCONNECTED, mapWgStateToPhase(WgState.DISCONNECTED))
        assertEquals(ConnectionPhase.PREPARING, mapWgStateToPhase(WgState.PREPARING))
        assertEquals(ConnectionPhase.CONNECTING, mapWgStateToPhase(WgState.CONNECTING))
        assertEquals(ConnectionPhase.ESTABLISHING_TUNNEL, mapWgStateToPhase(WgState.ESTABLISHING_TUNNEL))
        assertEquals(ConnectionPhase.VERIFYING_CONNECTION, mapWgStateToPhase(WgState.VERIFYING_CONNECTION))
        assertEquals(ConnectionPhase.CONNECTED, mapWgStateToPhase(WgState.CONNECTED))
        assertEquals(ConnectionPhase.RECONNECTING, mapWgStateToPhase(WgState.RECONNECTING))
        assertEquals(ConnectionPhase.DISCONNECTING, mapWgStateToPhase(WgState.DISCONNECTING))
        assertEquals(ConnectionPhase.ERROR, mapWgStateToPhase(WgState.ERROR))
    }

    // ---------- registration + capability discovery ----------

    @Test
    fun `registerAll exposes exactly the three bundled engines`() {
        EngineAdapters.registerAll()
        assertEquals(3, EngineRegistry.count())
        assertEquals(
            setOf(EngineId.SINGBOX, EngineId.WIREGUARD, EngineId.OPENVPN),
            EngineRegistry.all().map { it.capabilities.id }.toSet(),
        )
        assertTrue(EngineRegistry.byId(EngineId.SINGBOX)!!.capabilities.available)
        assertTrue(EngineRegistry.byId(EngineId.WIREGUARD)!!.capabilities.available)
        assertTrue(EngineRegistry.byId(EngineId.OPENVPN)!!.capabilities.available)
        // verified capability flags — the v124/v125 contracts, not aspirations
        EngineRegistry.all().forEach {
            assertTrue("cancel-during-start expected for ${it.capabilities.id}", it.capabilities.cancelDuringStart)
            assertTrue("bounded disconnect expected for ${it.capabilities.id}", it.capabilities.boundedDisconnect)
            assertEquals(3, it.capabilities.reconnectAttempts)
        }
    }

    @Test
    fun `capability TUN models guarantee single ownership`() {
        EngineAdapters.registerAll()
        val models = EngineRegistry.all().associate { it.capabilities.id to it.capabilities.tunModel }
        // three DISTINCT models — no two engines claim the same TUN ownership
        assertEquals(3, models.values.toSet().size)
        assertEquals(
            io.otared.core.engine.TunModel.LIBBOX_SHARED_TUN, models[EngineId.SINGBOX],
        )
    }

    @Test
    fun `adapter validate delegates to the shared EngineValidator`() {
        EngineAdapters.registerAll()
        val out = EngineRegistry.byId(EngineId.SINGBOX)!!.validate(vlessLink)
        assertEquals(EngineId.SINGBOX, (out as ValidationOutcome.Valid).engine)
        val wrongEngine = EngineRegistry.byId(EngineId.SINGBOX)!!
            .validate("[Interface]\nPrivateKey = AAA\n")
        assertTrue(wrongEngine is ValidationOutcome.Invalid)
    }

    @Test
    fun `adapter routing agrees with EngineSelector`() {
        // the contract layer and the coordinator must agree on who owns what
        assertTrue(
            io.otared.core.engine.EngineSelector.engineFor(null, isWireguardConf = true, isOpenVpnConf = false)
                == "WIREGUARD",
        )
        assertTrue(
            io.otared.core.engine.EngineSelector.engineFor(null, isWireguardConf = false, isOpenVpnConf = true)
                == "OPENVPN",
        )
        assertTrue(
            io.otared.core.engine.EngineSelector.engineFor("vless", isWireguardConf = false, isOpenVpnConf = false)
                == "SINGBOX",
        )
    }
}

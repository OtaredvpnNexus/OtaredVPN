package io.otared.vpn.engine

import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Quick Settings tile: one tap to connect / disconnect the tunnel.
 *
 * v152 (master brief PART 1B) — three corrections over the v115 tile:
 *
 *  1. The tile now mirrors the AGGREGATE status ([EngineController.uiStatus]),
 *     not the raw shared-service status — an OpenVPN session lives in its own
 *     `:openvpn` process, so the old source kept the tile INACTIVE (and a tap
 *     tried to START the sing-box service over the live OVPN TUN) while the
 *     user's real VPN was connected. Same source of truth as the home hero
 *     (v113), no independent state.
 *  2. The tile now LISTENS while the panel shows it: a status change while the
 *     QS panel is open used to leave a stale tile (no listener at all).
 *  3. Taps route through the CENTRAL coordinator — [ConnectionCoordinator
 *     .startMain] picks the engine the user actually has (OVPN / WireGuard /
 *     sing-box, including the no-profile fallbacks), [stopPrimary] stops the
 *     engine that OWNS the session (an OpenVPN session needs its own
 *     disconnect; the shared service stop cannot reach the `:openvpn`
 *     process). A tap during STOPPING is a no-op: starting while the previous
 *     session is still tearing down races the duplicate-START guard and was
 *     one of the "press Connect twice" causes. A tap while ACQUIRING cancels
 *     the pending connect (v124 semantics — disconnect during startup).
 */
class OtaredTileService : TileService() {

    private var listeningScope: CoroutineScope? = null

    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
        // keep the tile live while the panel is open — every aggregate status
        // transition re-renders it (map to STATE_* is pure and unit-pinned)
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
        listeningScope = scope
        scope.launch {
            EngineController.uiStatus.collect { refreshTile() }
        }
    }

    override fun onStopListening() {
        listeningScope?.cancel()
        listeningScope = null
        super.onStopListening()
    }

    override fun onClick() {
        super.onClick()
        val status = EngineController.uiStatus.value
        when {
            // teardown in flight — a start here would collide with the stop
            status == ServiceStatus.STOPPING -> Unit
            // connected OR acquiring: one tap stops / cancels the pending connect
            status == ServiceStatus.STARTED || UiStatusMapper.isAcquiring(status) ->
                ConnectionCoordinator.stopPrimary(this)
            // idle: start the engine the user actually selected (central router)
            else -> ConnectionCoordinator.startMain(this)
        }
        refreshTile()
    }

    private fun refreshTile() {
        val tile = qsTile ?: return
        tile.state = tileStateFor(EngineController.uiStatus.value)
        tile.updateTile()
    }

    companion object {

        /** Pure tile-state mapping — pinned by OtaredTileStateTest. */
        internal fun tileStateFor(status: ServiceStatus): Int = when (status) {
            ServiceStatus.STARTED -> Tile.STATE_ACTIVE
            // acquiring states stay ACTIVE (the connect is in flight; a tap cancels it)
            ServiceStatus.STARTING, ServiceStatus.VERIFYING, ServiceStatus.RECONNECTING ->
                Tile.STATE_ACTIVE
            // disconnecting/idle/failed → INACTIVE (taps during STOPPING are ignored)
            else -> Tile.STATE_INACTIVE
        }
    }
}

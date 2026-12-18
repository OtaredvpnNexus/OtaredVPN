package io.otared.vpn.engine

import io.otared.vpn.R
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v152 (master brief PART 1B/1C): pins the QS-tile and home-screen-widget
 * state mappings to the AGGREGATE status — the same source of truth as the
 * home hero — and to the cancel-on-tap semantics (a tap while ACQUIRING
 * cancels the pending connect; a tap while STOPPING must do NOTHING).
 *
 * Behavior that must never regress:
 *  - an OpenVPN session (aggregate STARTED with the shared service STOPPED)
 *    renders the tile ACTIVE and the widget ON;
 *  - acquiring states (STARTING/VERIFYING/RECONNECTING) stay "active-ish" and
 *    cancel on tap (v124 semantics — disconnect during startup);
 *  - STOPPING renders inactive; both widgets ignore taps during it.
 */
class OtaredTileWidgetStateTest {

    // ---- QS tile states ----

    @Test
    fun `tile ACTIVE only for connected and acquiring states`() {
        assertEquals(android.service.quicksettings.Tile.STATE_ACTIVE, OtaredTileService.tileStateFor(ServiceStatus.STARTED))
        assertEquals(android.service.quicksettings.Tile.STATE_ACTIVE, OtaredTileService.tileStateFor(ServiceStatus.STARTING))
        assertEquals(android.service.quicksettings.Tile.STATE_ACTIVE, OtaredTileService.tileStateFor(ServiceStatus.VERIFYING))
        assertEquals(android.service.quicksettings.Tile.STATE_ACTIVE, OtaredTileService.tileStateFor(ServiceStatus.RECONNECTING))
    }

    @Test
    fun `tile INACTIVE for stopping, idle and failed`() {
        assertEquals(android.service.quicksettings.Tile.STATE_INACTIVE, OtaredTileService.tileStateFor(ServiceStatus.STOPPING))
        assertEquals(android.service.quicksettings.Tile.STATE_INACTIVE, OtaredTileService.tileStateFor(ServiceStatus.STOPPED))
    }

    // ---- home-screen widget visuals ----

    @Test
    fun `widget ON only for the verified connected state`() {
        assertTrue(OtaredWidgetProvider.visualFor(ServiceStatus.STARTED).on)
        assertFalse(OtaredWidgetProvider.visualFor(ServiceStatus.STARTING).on)
        assertFalse(OtaredWidgetProvider.visualFor(ServiceStatus.VERIFYING).on)
        assertFalse(OtaredWidgetProvider.visualFor(ServiceStatus.STOPPING).on)
        assertFalse(OtaredWidgetProvider.visualFor(ServiceStatus.STOPPED).on)
    }

    @Test
    fun `widget shows progress wording while acquiring and disconnecting`() {
        assertEquals(R.string.widget_state_connecting, OtaredWidgetProvider.visualFor(ServiceStatus.STARTING).statusTextRes)
        assertEquals(R.string.widget_state_connecting, OtaredWidgetProvider.visualFor(ServiceStatus.VERIFYING).statusTextRes)
        assertEquals(R.string.widget_state_connecting, OtaredWidgetProvider.visualFor(ServiceStatus.RECONNECTING).statusTextRes)
        assertEquals(R.string.widget_state_stopping, OtaredWidgetProvider.visualFor(ServiceStatus.STOPPING).statusTextRes)
    }

    @Test
    fun `widget OFF wording for idle`() {
        assertEquals(R.string.widget_state_off, OtaredWidgetProvider.visualFor(ServiceStatus.STOPPED).statusTextRes)
    }

    @Test
    fun `widget state colors are distinct so OFF-ON-PROGRESS read at a glance`() {
        val off = OtaredWidgetProvider.visualFor(ServiceStatus.STOPPED).statusColor
        val on = OtaredWidgetProvider.visualFor(ServiceStatus.STARTED).statusColor
        val progress = OtaredWidgetProvider.visualFor(ServiceStatus.STARTING).statusColor
        assertTrue(off != on && on != progress && off != progress)
    }

    // ---- shared cancel-on-tap semantics (tile + widget + hero agree) ----

    @Test
    fun `acquiring states cancel on tap — the disconnect-during-startup rule`() {
        // the tile/widget route taps to stopPrimary when isAcquiring is true
        assertTrue(UiStatusMapper.isAcquiring(ServiceStatus.STARTING))
        assertTrue(UiStatusMapper.isAcquiring(ServiceStatus.VERIFYING))
        assertTrue(UiStatusMapper.isAcquiring(ServiceStatus.RECONNECTING))
        assertFalse(UiStatusMapper.isAcquiring(ServiceStatus.STOPPING))
        assertFalse(UiStatusMapper.isAcquiring(ServiceStatus.STOPPED))
    }
}

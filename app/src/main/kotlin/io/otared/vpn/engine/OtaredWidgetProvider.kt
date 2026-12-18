package io.otared.vpn.engine

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.widget.RemoteViews
import io.otared.vpn.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * v152 (master brief PART 1C) — the OtaredVPN home-screen widget.
 *
 * Rules honored here (locked brief §PART 1C):
 *  - ONE brand mark: the same [R.drawable.ic_tile_logo] monochrome "O" the QS
 *    tile uses (the launcher logo's silhouette) — no invented artwork.
 *  - ONE shared source of truth: [EngineController.uiStatus] — the SAME
 *    aggregate flow the home hero and the QS tile read. No independent
 *    connection logic: taps route through [ConnectionCoordinator.startMain] /
 *    [stopPrimary] exactly like the tile.
 *  - NO stale states: an in-process collector pushes a fresh render on EVERY
 *    aggregate status transition ([installStatusSync], installed once from
 *    OtaredApplication.onCreate). updatePeriodMs=0 — no timer can resurrect a
 *    state the engine left. Rapid taps are safe: duplicate STARTs are dropped
 *    by the service guard, a second stop is an idempotent no-op, and a tap
 *    during STOPPING does nothing (it cannot race the teardown).
 *  - A disconnect request during startup cancels the pending connect (v124
 *    acquiring-state semantics, same mapping as the tile and the hero).
 */
class OtaredWidgetProvider : AppWidgetProvider() {

    override fun onUpdate(context: Context, manager: AppWidgetManager, ids: IntArray) {
        pushAll(context)
    }

    override fun onEnabled(context: Context) {
        pushAll(context)
    }

    override fun onReceive(context: Context, intent: Intent) {
        super.onReceive(context, intent)
        if (intent.action == ACTION_TOGGLE) {
            toggle(context)
        }
    }

    companion object {

        const val ACTION_TOGGLE = "io.otared.vpn.action.WIDGET_TOGGLE"

        private const val OFF_COLOR = -0x6662598 // #9AA0A6 neutral gray
        private const val ON_COLOR = -0xCB3594   // #34A853 green (connected)
        private const val PROGRESS_COLOR = -0x4665A4 // #B99A5B brand gold

        /** Pure status→visual mapping — pinned by OtaredWidgetVisualTest. */
        internal data class WidgetVisual(val statusTextRes: Int, val statusColor: Int, val on: Boolean)

        internal fun visualFor(status: ServiceStatus): WidgetVisual = when (status) {
            ServiceStatus.STARTED -> WidgetVisual(R.string.widget_state_on, ON_COLOR, true)
            ServiceStatus.STARTING, ServiceStatus.VERIFYING, ServiceStatus.RECONNECTING ->
                WidgetVisual(R.string.widget_state_connecting, PROGRESS_COLOR, false)
            ServiceStatus.STOPPING ->
                WidgetVisual(R.string.widget_state_stopping, PROGRESS_COLOR, false)
            else -> WidgetVisual(R.string.widget_state_off, OFF_COLOR, false)
        }

        /**
         * Install the process-wide status→widget push. Called once from
         * OtaredApplication.onCreate; guarded so re-entry is a no-op. The
         * collector is cheap and self-no-ops when no widget is on the home
         * screen (appWidgetIds empty).
         */
        @Volatile
        private var syncInstalled = false
        private val syncScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

        fun installStatusSync(app: Context) {
            if (syncInstalled) return
            syncInstalled = true
            val appContext = app.applicationContext
            syncScope.launch {
                EngineController.uiStatus.collect {
                    runCatching { pushAll(appContext) }
                }
            }
        }

        /** Render every bound widget from the CURRENT aggregate status. */
        fun pushAll(context: Context) {
            runCatching {
                val manager = AppWidgetManager.getInstance(context) ?: return
                val ids = manager.getAppWidgetIds(ComponentName(context, OtaredWidgetProvider::class.java))
                ids.forEach { id -> pushOne(context, manager, id) }
            }
        }

        private fun pushOne(context: Context, manager: AppWidgetManager, id: Int) {
            val status = EngineController.uiStatus.value
            val visual = visualFor(status)
            val views = RemoteViews(context.packageName, R.layout.widget_otared).apply {
                setTextViewText(R.id.widget_status, context.getString(visual.statusTextRes))
                setTextColor(R.id.widget_status, visual.statusColor)
                setInt(
                    R.id.widget_root,
                    "setBackgroundResource",
                    if (visual.on) R.drawable.widget_bg_on else R.drawable.widget_bg_off,
                )
                // whole widget = one tap toggle, through the central coordinator
                setOnClickPendingIntent(R.id.widget_root, togglePendingIntent(context))
            }
            manager.updateAppWidget(id, views)
        }

        private fun togglePendingIntent(context: Context): PendingIntent {
            val intent = Intent(context, OtaredWidgetProvider::class.java).apply {
                action = ACTION_TOGGLE
                setPackage(context.packageName)
            }
            return PendingIntent.getBroadcast(
                context,
                0,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        }

        /**
         * One tap = the SAME routing the QS tile performs (central controller,
         * no widget-specific connection logic).
         */
        private fun toggle(context: Context) {
            val status = EngineController.uiStatus.value
            when {
                status == ServiceStatus.STOPPING -> Unit // teardown in flight — do not race it
                status == ServiceStatus.STARTED || UiStatusMapper.isAcquiring(status) ->
                    ConnectionCoordinator.stopPrimary(context)
                else -> ConnectionCoordinator.startMain(context)
            }
        }
    }
}

package io.otared.vpn.ui

import android.app.Activity
import android.content.Context
import android.os.Build
import android.os.PowerManager
import io.otared.vpn.engine.EngineLog
import io.otared.vpn.engine.ThermalGuard

/**
 * Official Android high-refresh-rate & adaptive frame-pacing coordinator (90Hz / 120Hz / 144Hz).
 *
 * Design principles:
 *  - NEVER forces 120Hz/144Hz artificially on 60Hz displays (strictly selects from the
 *    display's own native [android.view.Display.Mode] table matching current resolution).
 *  - Respects Android Power Saver ([PowerManager.isPowerSaveMode]) and Android Thermal API
 *    ([ThermalGuard.isUnderThermalPressure]) by releasing the high-Hz preference cleanly.
 *  - On Android 14–16 (API 34+), enables [android.view.Window.setFrameRateBoostOnTouchEnabled]
 *    so the system engages up to 144Hz on scroll/touch/animation and steps down automatically
 *    while idle (zero wasted idle CPU/GPU power).
 */
object DisplayRefreshRateHelper {

    data class ModeSpec(
        val modeId: Int,
        val physicalWidth: Int,
        val physicalHeight: Int,
        val refreshRate: Float,
    )

    private const val MAX_TARGET_HZ = 144.5f
    private const val MIN_HIGH_HZ = 61.0f

    /**
     * Pure, JVM-testable mode selector. Returns the optimal native high-refresh
     * [ModeSpec] matching current display resolution (up to 144Hz), or null when
     * the display is 60Hz-only, Power Saver is active, or thermal pressure is elevated.
     */
    fun selectOptimalMode(
        modes: List<ModeSpec>,
        currentWidth: Int,
        currentHeight: Int,
        powerSaveMode: Boolean,
        underThermalPressure: Boolean,
    ): ModeSpec? {
        if (powerSaveMode || underThermalPressure) return null
        return modes
            .asSequence()
            .filter { it.physicalWidth == currentWidth && it.physicalHeight == currentHeight }
            .filter { it.refreshRate in MIN_HIGH_HZ..MAX_TARGET_HZ }
            .maxByOrNull { it.refreshRate }
    }

    /**
     * Applies adaptive high-refresh-rate settings to [activity]'s window.
     * Safe across Android 7–16 (API 24–36); zero visual or layout changes.
     */
    fun applyTo(activity: Activity) {
        val window = activity.window ?: return
        val pm = activity.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val powerSave = pm?.isPowerSaveMode == true
        val thermal = ThermalGuard.isUnderThermalPressure()

        // Android 14+ (API 34+): Official Adaptive Refresh Rate touch-boost API.
        // Boosts to display's 120Hz/144Hz on scroll/touch and automatically steps down
        // to 60Hz when static — avoids overheating LTPO/AMOLED phones vs hard-locking modeId!
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            runCatching {
                window.frameRateBoostOnTouchEnabled = !powerSave && !thermal
            }
            return
        }

        // Android 11–13 (API 30–33): Request native high-refresh display mode if supported
        // at current physical resolution (only when not in power-save or thermal pressure).
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            runCatching {
                val display = activity.display ?: return
                val current = display.mode ?: return
                val supported = display.supportedModes.map { m ->
                    ModeSpec(m.modeId, m.physicalWidth, m.physicalHeight, m.refreshRate)
                }
                val chosen = selectOptimalMode(
                    modes = supported,
                    currentWidth = current.physicalWidth,
                    currentHeight = current.physicalHeight,
                    powerSaveMode = powerSave,
                    underThermalPressure = thermal,
                )
                val targetModeId = chosen?.modeId ?: 0
                val attrs = window.attributes
                if (attrs.preferredDisplayModeId != targetModeId) {
                    attrs.preferredDisplayModeId = targetModeId
                    window.attributes = attrs
                    EngineLog.step(
                        activity,
                        if (chosen != null) {
                            "display: high-refresh mode requested (${chosen.refreshRate.toInt()}Hz, modeId=${chosen.modeId})"
                        } else {
                            "display: default refresh mode (current=${current.refreshRate.toInt()}Hz, powerSave=$powerSave, thermal=$thermal)"
                        },
                    )
                }
            }
        }
    }
}

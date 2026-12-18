package io.otared.vpn.engine

import android.content.Context
import android.os.Build
import android.os.PowerManager
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Official Android Thermal API observer (PowerManager.ThermalStatus, API 29+).
 *
 * Allows non-essential UI animations and periodic quality probes to throttle
 * automatically when the device reports moderate or higher thermal pressure,
 * without ever weakening VPN encryption, socket protection, or tunnel keepalive.
 */
object ThermalGuard {

    private val _thermalStatus = MutableStateFlow(0)
    val thermalStatus: StateFlow<Int> = _thermalStatus.asStateFlow()

    @Volatile private var installed = false

    fun install(context: Context) {
        if (installed || Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return
        installed = true
        runCatching {
            val pm = context.getSystemService(PowerManager::class.java) ?: return
            _thermalStatus.value = pm.currentThermalStatus
            pm.addThermalStatusListener { status ->
                _thermalStatus.value = status
            }
        }
    }

    /** True when the OS reports THERMAL_STATUS_MODERATE (2) or higher on API 29+. */
    fun isUnderThermalPressure(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            _thermalStatus.value >= PowerManager.THERMAL_STATUS_MODERATE

    /** Human-readable status label for diagnostics reports. */
    fun statusLabel(): String {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return "UNSUPPORTED(<API29)"
        return when (_thermalStatus.value) {
            PowerManager.THERMAL_STATUS_NONE -> "NONE"
            PowerManager.THERMAL_STATUS_LIGHT -> "LIGHT"
            PowerManager.THERMAL_STATUS_MODERATE -> "MODERATE"
            PowerManager.THERMAL_STATUS_SEVERE -> "SEVERE"
            PowerManager.THERMAL_STATUS_CRITICAL -> "CRITICAL"
            PowerManager.THERMAL_STATUS_EMERGENCY -> "EMERGENCY"
            PowerManager.THERMAL_STATUS_SHUTDOWN -> "SHUTDOWN"
            else -> "STATUS_${_thermalStatus.value}"
        }
    }
}

package io.otared.vpn.traffic

import io.otared.vpn.data.EngineRef
import io.otared.vpn.engine.EngineController
import io.otared.vpn.engine.OpenVpnEngine
import io.otared.vpn.engine.ServiceStatus
import io.otared.vpn.engine.WireGuardEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Live connection quality from REAL measurements only: one TCP-connect sample
 * to a public IP:443 every 5 s while a tunnel is connected. Ping = median of
 * the window, jitter = mean absolute step between consecutive successful
 * samples, packet loss = failed/total ratio in the window. When no sample
 * succeeds the ping is reported as null — the UI shows "unavailable", never a
 * fabricated number.
 */
object LiveQualityMonitor {

    data class LiveQuality(
        val pingMs: Double? = null,     // median of successful samples
        val jitterMs: Double? = null,   // mean |Δ| between consecutive successes
        val lossPct: Double? = null,    // failures / total attempts in window
        val samples: Int = 0,
    )

    private const val WINDOW = 12
    private const val INTERVAL_NORMAL_MS = 10_000L
    private const val INTERVAL_THERMAL_MS = 20_000L

    private val _quality = MutableStateFlow(LiveQuality())
    val quality: StateFlow<LiveQuality> = _quality

    private var job: Job? = null
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val successes = ArrayDeque<Double>()
    private var attempts = 0
    private var failures = 0
    private val activeConsumers = java.util.concurrent.atomic.AtomicInteger(0)

    /**
     * Demand-driven lifecycle (v2.1.0 battery & thermal optimization):
     * Call [acquire] when a consumer (TrafficScreen or active TradeModeEngine)
     * actually needs live TCP RTT/jitter/loss samples, and [release] on exit.
     * Avoids waking the cellular/Wi-Fi radio every 5s in the background!
     */
    fun acquire() {
        if (activeConsumers.incrementAndGet() == 1) {
            start()
        }
    }

    fun release() {
        val left = activeConsumers.decrementAndGet()
        if (left <= 0) {
            activeConsumers.set(0)
            stop()
        }
    }

    fun start() {
        if (job?.isActive == true) return
        job = scope.launch {
            while (isActive) {
                if (tunnelConnected()) {
                    val sample = measure()
                    attempts++
                    if (sample == null) {
                        failures++
                    } else {
                        successes.addLast(sample)
                        while (successes.size > WINDOW) successes.removeFirst()
                    }
                    _quality.value = compute()
                } else {
                    reset()
                }
                val interval = if (io.otared.vpn.engine.ThermalGuard.isUnderThermalPressure()) {
                    INTERVAL_THERMAL_MS
                } else {
                    INTERVAL_NORMAL_MS
                }
                delay(interval)
            }
        }
    }

    fun stop() {
        job?.cancel()
        job = null
        reset()
    }

    private fun reset() {
        successes.clear()
        attempts = 0
        failures = 0
        _quality.value = LiveQuality()
    }

    private fun tunnelConnected(): Boolean =
        EngineController.killSwitchActive.value.not() && (
            WireGuardEngine.state.value == io.otared.vpn.engine.WgState.CONNECTED ||
                OpenVpnEngine.state.value == io.otared.vpn.engine.OvpnState.CONNECTED ||
                EngineController.serviceStatus.value == ServiceStatus.STARTED
            )

    /** One real TCP-connect round trip; null when it fails (counted as loss). */
    private fun measure(): Double? = runCatching {
        val start = System.nanoTime()
        Socket().use { it.connect(InetSocketAddress("1.1.1.1", 443), 2500) }
        (System.nanoTime() - start) / 1e6
    }.getOrNull()

    private fun compute(): LiveQuality {
        val loss = if (attempts > 0) (failures * 100.0 / attempts) else null
        if (successes.isEmpty()) return LiveQuality(pingMs = null, jitterMs = null, lossPct = loss, samples = attempts)
        val sorted = successes.sorted()
        val ping = sorted[sorted.size / 2]
        val jitter = if (successes.size >= 2) {
            var sum = 0.0
            var n = 0
            var prev = successes.first()
            successes.drop(1).forEach { s ->
                sum += kotlin.math.abs(s - prev); prev = s; n++
            }
            if (n > 0) sum / n else null
        } else null
        return LiveQuality(pingMs = ping, jitterMs = jitter, lossPct = loss, samples = attempts)
    }

    /** Engine name of the currently connected tunnel (for quality context). */
    fun activeEngineName(): String = EngineRef.active()?.engine ?: ""
}

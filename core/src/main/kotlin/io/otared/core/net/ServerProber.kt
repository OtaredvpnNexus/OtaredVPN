package io.otared.core.net

import io.otared.core.model.ServerConfig
import java.net.InetSocketAddress
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicInteger
import kotlin.math.sqrt

/** Latency statistics for one server. */
data class ProbeResult(
    val server: ServerConfig,
    val successCount: Int,
    val attemptCount: Int,
    val minMs: Double,
    val avgMs: Double,
    val jitterMs: Double, // std-dev of samples
    val score: Double, // combined quality score (higher = better)
) {
    val lossRate: Double get() = if (attemptCount == 0) 1.0 else 1.0 - successCount.toDouble() / attemptCount
    val isReachable: Boolean get() = successCount > 0
    val latencyMs: Double get() = avgMs
}

/** Quality probe used by Fastest / Automatic modes. TCP-based, works from JVM and Android. */
interface ServerProber {
    fun probe(server: ServerConfig, attempts: Int = 3, timeoutMs: Int = 3000): ProbeResult
}

/**
 * Real TCP connect probe: N sequential connections, measures connect latency,
 * computes jitter (std-dev) and success rate. Score penalises loss and jitter;
 * low ping alone is NOT treated as high quality.
 */
class TcpServerProber(
    private val resolver: (String) -> Array<InetAddress> = { InetAddress.getAllByName(it) },
    private val clock: () -> Long = { System.nanoTime() },
) : ServerProber {

    override fun probe(server: ServerConfig, attempts: Int, timeoutMs: Int): ProbeResult {
        val samples = mutableListOf<Double>()
        var failures = 0
        var lastException: Exception? = null
        repeat(attempts) {
            try {
                val start = clock()
                val socket = Socket()
                val addresses = resolver(server.server)
                if (addresses.isEmpty()) throw java.net.UnknownHostException(server.server)
                socket.bind(null)
                socket.connect(InetSocketAddress(addresses[0], server.port), timeoutMs)
                val elapsed = (clock() - start) / 1_000_000.0
                socket.close()
                samples += elapsed
            } catch (e: Exception) {
                failures++
                lastException = e
            }
        }
        if (samples.isEmpty()) {
            return ProbeResult(server, 0, attempts, Double.MAX_VALUE, Double.MAX_VALUE, Double.MAX_VALUE, 0.0)
        }
        val min = samples.min()
        val avg = samples.average()
        val jitter = if (samples.size > 1) sqrt(samples.map { (it - avg) * (it - avg) }.average()) else 0.0
        val success = samples.size
        // Combined score: 100/avg + jitter penalty + loss penalty. Normalised 0..100.
        val lossPenalty = (failures.toDouble() / attempts) * 40
        val jitterPenalty = (jitter / avg.coerceAtLeast(1.0)).coerceAtMost(1.0) * 20
        val raw = 100.0 * (100.0 / avg.coerceAtLeast(1.0)) / (100.0 / 100.0) // avg 100ms -> 100 pts
        val score = (raw.coerceAtMost(100.0) - lossPenalty - jitterPenalty).coerceAtLeast(0.0)
        return ProbeResult(server, success, attempts, min, avg, jitter, score)
    }
}

/** Connection modes available on the home screen. */
enum class ConnectMode { FASTEST, AUTOMATIC, MANUAL }

/** Selection policy over probe results. */
object ServerSelector {
    fun pick(mode: ConnectMode, results: List<ProbeResult>, currentBest: ServerConfig?): ServerConfig? {
        val reachable = results.filter { it.isReachable }
        return when (mode) {
            ConnectMode.MANUAL -> currentBest ?: reachable.minByOrNull { it.avgMs }?.server
            ConnectMode.FASTEST -> reachable.maxByOrNull { it.score }?.server
            ConnectMode.AUTOMATIC -> {
                // Prefer stability: success rate and jitter first, then latency.
                reachable.filter { it.lossRate <= 0.34 }
                    .maxByOrNull { it.score }
                    ?.server
                    ?: reachable.minByOrNull { it.avgMs }?.server
            }
        }
    }
}

/** Counts probe jobs; used by UI to show progress. */
class ProbeProgress {
    private val done = AtomicInteger(0)
    fun tick(): Int = done.incrementAndGet()
}

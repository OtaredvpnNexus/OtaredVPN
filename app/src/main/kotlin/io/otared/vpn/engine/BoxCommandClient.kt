package io.otared.vpn.engine

import io.nekohasekai.libbox.CommandClient
import io.nekohasekai.libbox.CommandClientHandler
import io.nekohasekai.libbox.CommandClientOptions
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LogIterator
import io.nekohasekai.libbox.OutboundGroupIterator
import io.nekohasekai.libbox.OutboundGroupItemIterator
import io.nekohasekai.libbox.StatusMessage
import io.otared.vpn.OtaredApplication
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/** Live engine data for the UI: traffic, status, logs. */
class BoxCommandClient : CommandClientHandler {

    data class TrafficState(
        val uplinkBps: Long = 0,
        val downlinkBps: Long = 0,
        val uplinkTotal: Long = 0,
        val downlinkTotal: Long = 0,
        val connectionsIn: Int = 0,
        val connectionsOut: Int = 0,
        val memory: Long = 0,
    )

    data class ServerQuality(val tag: String, val delayMs: Int, val alive: Boolean)

    private val _traffic = MutableStateFlow(TrafficState())
    val traffic: StateFlow<TrafficState> = _traffic

    private val _logLines = MutableStateFlow<List<String>>(emptyList())
    val logLines: StateFlow<List<String>> = _logLines

    private val _quality = MutableStateFlow<List<ServerQuality>>(emptyList())
    val quality: StateFlow<List<ServerQuality>> = _quality

    private var client: CommandClient? = null

    fun start() {
        if (client != null) return
        val options = CommandClientOptions()
        options.addCommand(Libbox.CommandStatus)
        options.addCommand(Libbox.CommandLog)
        options.addCommand(Libbox.CommandGroup)
        val c = CommandClient(this, options)
        c.connect()
        client = c
    }

    fun stop() {
        client?.disconnect()
        client = null
    }

    /** Asks the engine to test an outbound through the real tunnel. */
    fun urlTest(outboundTag: String) {
        runCatching { client?.urlTest(outboundTag) }
    }

    // ---------- CommandClientHandler ----------

    override fun connected() {
        // engine stream attached
    }

    override fun disconnected(message: String?) {
        if (message != null && message.isNotBlank()) {
            appendLog("engine: $message")
        }
    }

    override fun setDefaultLogLevel(level: Int) {}

    override fun clearLogs() {
        _logLines.value = emptyList()
    }

    override fun writeLogs(messageList: LogIterator?) {
        val list = messageList ?: return
        val buffer = mutableListOf<String>()
        while (list.hasNext()) {
            val entry = list.next()
            buffer += "${entry.level} ${entry.message}"
        }
        if (buffer.isNotEmpty()) appendLog(*buffer.toTypedArray())
    }

    private fun appendLog(vararg lines: String) {
        val current = _logLines.value
        val next = (current + lines).takeLast(MAX_LOG_LINES)
        _logLines.value = next
    }

    override fun writeStatus(message: StatusMessage?) {
        val m = message ?: return
        _traffic.value = TrafficState(
            uplinkBps = m.uplink,
            downlinkBps = m.downlink,
            uplinkTotal = m.uplinkTotal,
            downlinkTotal = m.downlinkTotal,
            connectionsIn = m.connectionsIn,
            connectionsOut = m.connectionsOut,
            memory = m.memory,
        )
    }

    override fun writeGroups(message: OutboundGroupIterator?) {
        // groups (urltest groups) are not used by the single-profile layout
    }

    override fun writeOutbounds(message: OutboundGroupItemIterator?) {
        val it = message ?: return
        val list = mutableListOf<ServerQuality>()
        while (it.hasNext()) {
            val item = it.next()
            val alive = item.urlTestTime > 0
            list += ServerQuality(item.tag, item.urlTestDelay, alive)
        }
        _quality.value = list
    }

    override fun initializeClashMode(modeList: io.nekohasekai.libbox.StringIterator?, currentMode: String?) {}

    override fun updateClashMode(newMode: String?) {}

    override fun writeConnectionEvents(events: io.nekohasekai.libbox.ConnectionEvents?) {}

    companion object {
        private const val MAX_LOG_LINES = 500
        private val instance = BoxCommandClient()
        fun shared(): BoxCommandClient = instance
    }
}

package io.otared.core

import io.otared.core.builder.EngineSettings
import io.otared.core.builder.SingBoxConfigBuilder
import io.otared.core.model.ConfigType
import io.otared.core.model.ProxyConfig
import io.otared.core.model.Security
import io.otared.core.model.ServerConfig
import io.otared.core.model.StreamSettings
import io.otared.core.model.Transport
import io.otared.core.trade.ThroughputMath
import io.otared.core.trade.TradingAppListCodec
import io.otared.core.trade.TradingAppSuggestions
import io.otared.core.trade.WsUpgradeVerdict
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class OptimizationModelsTest {

    // ---------- WsUpgradeVerdict: honest classification ----------

    @Test
    fun upgradeResponseIsDetected() {
        assertEquals(WsUpgradeVerdict.UPGRADED, WsUpgradeVerdict.classify("HTTP/1.1 101 Switching Protocols"))
    }

    @Test
    fun serverResponseWithoutUpgradeIsAliveNotUpgraded() {
        assertEquals(WsUpgradeVerdict.SERVER_RESPONDS, WsUpgradeVerdict.classify("HTTP/1.1 403 Forbidden"))
        assertEquals(WsUpgradeVerdict.SERVER_RESPONDS, WsUpgradeVerdict.classify("HTTP/1.1 400 Bad Request"))
        assertEquals(WsUpgradeVerdict.SERVER_RESPONDS, WsUpgradeVerdict.classify("HTTP/1.1 301 Moved Permanently"))
    }

    @Test
    fun malformedOrMissingStatusIsUnreachableNeverGuessed() {
        assertEquals(WsUpgradeVerdict.UNREACHABLE, WsUpgradeVerdict.classify(null))
        assertEquals(WsUpgradeVerdict.UNREACHABLE, WsUpgradeVerdict.classify(""))
        assertEquals(WsUpgradeVerdict.UNREACHABLE, WsUpgradeVerdict.classify("garbage line"))
    }

    // ---------- ThroughputMath ----------

    @Test
    fun mbpsIsRealBytesOverRealTime() {
        // 1 MB (10^6 bytes) over 1000 ms = exactly 8.0 Mbps
        assertEquals(8.0, ThroughputMath.mbps(1_000_000, 1_000)!!, 0.0001)
        assertEquals(0.0, ThroughputMath.mbps(0, 1_000)!!, 0.0001)
    }

    @Test
    fun invalidThroughputInputIsNull() {
        assertNull(ThroughputMath.mbps(1_000_000, 0))
        assertNull(ThroughputMath.mbps(1_000_000, -5))
        assertNull(ThroughputMath.mbps(-1, 1_000))
    }

    // ---------- Trading app suggestions ----------

    @Test
    fun mergeDeduplicatesAndKeepsUserEntriesFirst() {
        val merged = TradingAppSuggestions.merge(listOf("com.myapp", "net.metaquotes.metatrader5"), TradingAppSuggestions.allPackageNames())
        assertEquals("com.myapp", merged.first())
        assertEquals(merged.size, merged.toSet().size) // no duplicates
        assertTrue(merged.containsAll(TradingAppSuggestions.allPackageNames()))
    }

    @Test
    fun removeOnlyDropsSuggestions() {
        val remaining = TradingAppSuggestions.remove(
            listOf("com.myapp") + TradingAppSuggestions.allPackageNames(),
            TradingAppSuggestions.allPackageNames(),
        )
        assertEquals(listOf("com.myapp"), remaining)
    }

    @Test
    fun suggestionsAreRealisticPackageIds() {
        assertTrue(TradingAppSuggestions.allPackageNames().all { it.contains('.') })
        assertTrue(TradingAppSuggestions.allPackageNames().contains("net.metaquotes.metatrader5"))
    }

    @Test
    fun listCodecRoundTrip() {
        val list = listOf("com.a", "com.b")
        assertEquals(list, TradingAppListCodec.decode(TradingAppListCodec.encode(list)))
        assertEquals(emptyList<String>(), TradingAppListCodec.decode("not json"))
    }

    // ---------- TCP optimization: the builder flag is additive ----------

    private fun proxyConfig() = ServerConfig(
        ConfigType.VLESS, "srv.example.com", 443,
        ProxyConfig.Vless(uuid = "11111111-2222-3333-4444-555555555555"),
        StreamSettings().apply {
            transport = Transport.WS
            security = Security.TLS
            wsPath = "/ws"
            sni = "srv.example.com"
        },
    )

    @Test
    fun tcpFastOpenFlagEmittedWhenEnabled() {
        val root = SingBoxConfigBuilder.build(proxyConfig(), EngineSettings(tcpFastOpen = true))
        val outbound = root["outbounds"]!!.jsonArray[0].jsonObject
        assertTrue(outbound.containsKey("tcp_fast_open"))
        assertTrue(outbound["tcp_fast_open"]!!.jsonPrimitive.content == "true")
    }

    @Test
    fun defaultBuildStaysByteCompatibleWithoutTfo() {
        val root = SingBoxConfigBuilder.build(proxyConfig(), EngineSettings())
        val outbound = root["outbounds"]!!.jsonArray[0].jsonObject
        assertFalse(outbound.containsKey("tcp_fast_open"))
    }
}

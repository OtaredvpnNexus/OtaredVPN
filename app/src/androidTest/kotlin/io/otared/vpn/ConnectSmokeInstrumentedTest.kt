package io.otared.vpn

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.otared.core.engine.EngineId
import io.otared.core.engine.EngineRegistry
import io.otared.core.net.ConnectTimelineHub
import io.otared.vpn.engine.EngineAdapters
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * v127 (master prompt §3): SMOKE instrumentation test for the device-test
 * matrix. Compiles in CI via `:app:compileReleaseAndroidTestKotlin`; device
 * runs (`:app:connectedReleaseAndroidTest`) are UNVERIFIED in the sandbox —
 * no device attached. Deliberately does NOT attempt a VPN connect (the VPN
 * permission dialog makes automated connects fragile on a real device).
 */
@RunWith(AndroidJUnit4::class)
class ConnectSmokeInstrumentedTest {

    @Test
    fun appPackageIdentity() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assertEquals("io.otared.vpn", context.packageName)
    }

    @Test
    fun engineRegistryExposesTheThreeBundledEngines() {
        EngineRegistry.clear()
        EngineAdapters.registerAll()
        assertEquals(3, EngineRegistry.count())
        assertEquals(
            setOf(EngineId.SINGBOX, EngineId.WIREGUARD, EngineId.OPENVPN),
            EngineRegistry.all().map { it.capabilities.id }.toSet(),
        )
        assertTrue(EngineRegistry.byId(EngineId.SINGBOX)!!.capabilities.available)
    }

    @Test
    fun connectTimelineWorksOnAndroidRuntime() {
        ConnectTimelineHub.session.reset()
        ConnectTimelineHub.session.mark("instrumented_mark")
        val line = ConnectTimelineHub.session.summaryLine()
        assertTrue("summary must start at t+0", line.startsWith("t+0 "))
        ConnectTimelineHub.session.reset()
    }
}

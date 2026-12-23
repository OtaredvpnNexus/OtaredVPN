package io.otared.core.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EngineErrorCategoryTest {

    @Test
    fun `coroutine cancellations are classified as USER_CANCELLED and non-failure`() {
        val samples = listOf(
            "StandaloneCoroutine was cancelled",
            "CONNECTION FAILED: StandaloneCoroutine was cancelled",
            "Job was cancelled",
            "connect cancelled during arbitration",
            "USER_CANCELLED",
        )
        for (sample in samples) {
            val cat = EngineErrorCategory.classify(sample)
            assertEquals("Expected USER_CANCELLED for: $sample", EngineErrorCategory.USER_CANCELLED, cat)
            assertFalse("USER_CANCELLED must have isFailure=false", cat.isFailure)
            assertTrue("isCancellationMessage must be true for: $sample", EngineErrorCategory.isCancellationMessage(sample))
        }
    }

    @Test
    fun `unsupported xhttp transport is classified as UNSUPPORTED_TRANSPORT`() {
        val samples = listOf(
            "transport \"xhttp\" is not supported by the sing-box 1.14 core — use ws, grpc or httpupgrade — incorrect transport settings",
            "unsupported transport: xhttp",
            "xhttp is not supported on this core",
        )
        for (sample in samples) {
            assertEquals(EngineErrorCategory.UNSUPPORTED_TRANSPORT, EngineErrorCategory.classify(sample))
            assertFalse(EngineErrorCategory.isCancellationMessage(sample))
        }
    }

    @Test
    fun `external vpn conflict messages are classified properly`() {
        assertEquals(
            EngineErrorCategory.EXTERNAL_VPN_CONFLICT,
            EngineErrorCategory.classify("Your device is currently connected to another VPN service. Disconnect the existing VPN connection before connecting to OtaredVPN."),
        )
        assertEquals(
            EngineErrorCategory.EXTERNAL_VPN_CONFLICT,
            EngineErrorCategory.classify("conflict: detected EXTERNAL_VPN_ACTIVE (own=none, requested=primary)"),
        )
    }

    @Test
    fun `remaining structured error categories map cleanly`() {
        assertEquals(EngineErrorCategory.AUTHENTICATION_FAILED, EngineErrorCategory.classify("AUTH_FAILED from server"))
        assertEquals(EngineErrorCategory.AUTHENTICATION_FAILED, EngineErrorCategory.classify("wrong username or password"))
        assertEquals(EngineErrorCategory.INVALID_PROFILE, EngineErrorCategory.classify("invalid UUID in profile"))
        assertEquals(EngineErrorCategory.TUN_CREATION_FAILED, EngineErrorCategory.classify("tun establish returned null"))
        assertEquals(EngineErrorCategory.CONNECTION_TIMEOUT, EngineErrorCategory.classify("handshake timed out"))
        assertEquals(EngineErrorCategory.CORE_INITIALIZATION_FAILED, EngineErrorCategory.classify("setup-libbox failed"))
        assertEquals(EngineErrorCategory.SERVER_UNREACHABLE, EngineErrorCategory.classify("connection refused by peer"))
        assertEquals(EngineErrorCategory.UNEXPECTED_ENGINE_EXIT, EngineErrorCategory.classify("core died silently"))
        assertEquals(EngineErrorCategory.ENGINE_START_FAILED, EngineErrorCategory.classify("some unknown failure"))
        assertEquals(EngineErrorCategory.ENGINE_START_FAILED, EngineErrorCategory.classify(null))
        assertEquals(EngineErrorCategory.ENGINE_START_FAILED, EngineErrorCategory.classify("   "))
    }
}

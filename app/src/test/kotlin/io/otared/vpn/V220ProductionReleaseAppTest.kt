package io.otared.vpn

import io.otared.vpn.support.SupportMessages
import io.otared.vpn.support.SupportRedactor
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Comprehensive v2.2.0 Final Production Release app-layer tests:
 *  - Section 10: Exact 12 ready-made support topics & structured Persian/English template
 *  - Section 11: Strict zero-secret leakage guarantee in SupportRedactor & SupportMessages
 */
class V220ProductionReleaseAppTest {

    @Test
    fun `SupportMessages exposes all 12 production topics and official handle`() {
        assertEquals(12, SupportMessages.Topic.entries.size)
        assertEquals("Otaredwp", SupportMessages.SUPPORT_TELEGRAM)
    }

    @Test
    fun `SupportMessages formats exact Section 10 Persian template with all required fields`() {
        val snap = SupportMessages.SafeSupportSnapshot(
            userId = "4821",
            appVersion = "2.2.0 (code 160)",
            deviceModel = "2312DRA50G",
            manufacturer = "Xiaomi",
            androidVersion = "Android 16 (SDK 36)",
            coreName = "OpenVPN",
            protocol = "OpenVPN",
            connectionStatus = "DISCONNECTED",
            errorCode = "CONCURRENT_SESSION",
            selectedTopicTitle = "قطع شدن خودکار VPN",
            optionalUserMessage = "بعد از ۵ ثانیه قطع شد",
        )
        val msg = SupportMessages.formatTemplate(snap, persian = true)
        assertTrue(msg.contains("سلام پشتیبانی OtaredVPN"))
        assertTrue(msg.contains("شناسه کاربری: 4821"))
        assertTrue(msg.contains("نسخه برنامه: 2.2.0 (code 160)"))
        assertTrue(msg.contains("مدل دستگاه: 2312DRA50G"))
        assertTrue(msg.contains("سازنده دستگاه: Xiaomi"))
        assertTrue(msg.contains("نسخه اندروید: Android 16 (SDK 36)"))
        assertTrue(msg.contains("هسته فعال: OpenVPN"))
        assertTrue(msg.contains("پروتکل: OpenVPN"))
        assertTrue(msg.contains("وضعیت اتصال: DISCONNECTED"))
        assertTrue(msg.contains("کد خطا: CONCURRENT_SESSION"))
        assertTrue(msg.contains("موضوع انتخاب‌شده: قطع شدن خودکار VPN"))
        assertTrue(msg.contains("توضیحات کاربر:"))
        assertTrue(msg.contains("بعد از ۵ ثانیه قطع شد"))
    }

    @Test
    fun `SupportMessages and SupportRedactor strictly scrub all secrets, links, tokens, keys, and IPs`() {
        val dirtyNotes = """
            vless://11111111-2222-3333-4444-555555555555@45.134.38.19:443?security=reality#secret
            sub: https://panel.example.com/sub/secretToken123456
            password=MySuperSecretPass99
            PrivateKey = cO3o+K2T7j0z+2tW3G3V5w8Y1z2A4B6C8D0E2F4G6HI=
            ip=91.107.149.17
            Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig
        """.trimIndent()
        val snap = SupportMessages.SafeSupportSnapshot(
            userId = "4821",
            appVersion = "2.2.0 (code 160)",
            deviceModel = "2312DRA50G",
            manufacturer = "Xiaomi",
            androidVersion = "Android 16 (SDK 36)",
            coreName = "sing-box",
            protocol = "VLESS",
            connectionStatus = "DISCONNECTED",
            errorCode = "NONE",
            selectedTopicTitle = "مشکل اتصال",
            optionalUserMessage = dirtyNotes,
        )
        val msg = SupportMessages.formatTemplate(snap, persian = true)
        assertFalse("UUID must not leak", msg.contains("11111111-2222-3333-4444-555555555555"))
        assertFalse("VLESS link must not leak", msg.contains("vless://"))
        assertFalse("Subscription URL must not leak", msg.contains("panel.example.com"))
        assertFalse("Password must not leak", msg.contains("MySuperSecretPass99"))
        assertFalse("PrivateKey must not leak", msg.contains("cO3o+K2T7j0z+2tW3G3V5w8Y1z2A4B6C8D0E2F4G6HI="))
        assertFalse("Personal/Server IP must not leak", msg.contains("91.107.149.17"))
        assertFalse("Server IP in link must not leak", msg.contains("45.134.38.19"))
        assertFalse("Bearer token must not leak", msg.contains("eyJhbGciOiJIUzI1NiIs"))

        val pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC=\n-----END PRIVATE KEY-----"
        val maskedPem = SupportRedactor.maskSupportMessage(pem)
        assertFalse(maskedPem.contains("MIIEvQIBADAN"))
    }
}

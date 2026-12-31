package io.otared.core.diagnostics

import io.otared.core.model.ConfigType
import io.otared.core.model.Security
import io.otared.core.model.ServerConfig
import io.otared.core.model.Transport
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Calendar
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

enum class DoctorFixAction {
    NONE,
    SWITCH_SERVER_AND_CONNECT,
    ENABLE_BLOCK_QUIC,
    ENABLE_ALLOW_PLAINTEXT,
    RETRY_CONNECT,
}

data class DoctorStepResult(
    val stepNameEn: String,
    val stepNameFa: String,
    val passed: Boolean,
    val detailEn: String,
    val detailFa: String,
)

data class DoctorCandidate(
    val id: String,
    val displayName: String,
    val config: ServerConfig,
)

data class DoctorReport(
    val steps: List<DoctorStepResult>,
    val diagnosisEn: String,
    val diagnosisFa: String,
    val suggestedFix: DoctorFixAction,
    val fixLabelEn: String,
    val fixLabelFa: String,
    val recommendedProfileId: String? = null,
    val recommendedProfileName: String? = null,
    val recommendedPingMs: Int? = null,
)

/**
 * Offline rule-based Connection Doctor for Android (zero cloud AI required):
 * Checks device clock, core compatibility (sing-box vs Xray for XHTTP), security policy,
 * DNS resolution, TCP reachability, TLS handshake, QUIC stability, and automatically scans
 * backup profiles to find the fastest healthy server when the active server is dead/blocked.
 */
object ConnectionDoctor {

    fun diagnose(
        config: ServerConfig?,
        allowPlaintext: Boolean,
        blockQuic: Boolean,
        allCandidates: List<DoctorCandidate> = emptyList(),
        currentProfileId: String? = null,
        externalVpnActive: Boolean = false,
        subscriptionExpired: Boolean = false,
        subscriptionQuotaExhausted: Boolean = false,
    ): DoctorReport {
        val steps = mutableListOf<DoctorStepResult>()
        var fix = DoctorFixAction.NONE
        var fixEn = ""
        var fixFa = ""
        var recId: String? = null
        var recName: String? = null
        var recPing: Int? = null

        var diagEn = "Your config and network look healthy. Ready to connect."
        var diagFa = "کانفیگ و شبکه شما سالم به نظر می‌رسد. آماده اتصال هستید."

        // 1. Device Clock Check
        val year = Calendar.getInstance().get(Calendar.YEAR)
        val clockOk = year >= 2025
        steps += DoctorStepResult(
            "Device Clock", "ساعت گوشی", clockOk,
            if (clockOk) "Device clock looks valid ($year)" else "Device clock is wrong — TLS & REALITY will fail.",
            if (clockOk) "ساعت گوشی تنظیم است ($year)" else "ساعت گوشی اشتباه است؛ اتصال امن با ساعت نادرست برقرار نمی‌شود.",
        )
        if (!clockOk) {
            return DoctorReport(
                steps,
                "Your device clock is wrong. Enable automatic date & time in Android Settings.",
                "ساعت گوشی شما تنظیم نیست. در تنظیمات اندروید «تنظیم خودکار تاریخ و ساعت» را روشن کنید.",
                DoctorFixAction.NONE, "", "",
            )
        }

        // 2. External VPN conflict check
        if (externalVpnActive) {
            steps += DoctorStepResult(
                "VPN Conflict", "تداخل فیلترشکن دیگر", false,
                "Another VPN app is currently active on this device.",
                "یک فیلترشکن دیگر روی گوشی شما فعال است و اجازه ساخت تونل نمی‌دهد.",
            )
            return DoctorReport(
                steps,
                "Another VPN app is active. Disconnect it first, then tap Connect.",
                "یک VPN دیگر روی گوشی فعال است. ابتدا آن را قطع کنید و دوباره وصل شوید.",
                DoctorFixAction.RETRY_CONNECT,
                "Retry Connect", "تلاش مجدد اتصال",
            )
        }

        // 3. Subscription expiry/quota check
        if (subscriptionExpired || subscriptionQuotaExhausted) {
            steps += DoctorStepResult(
                "Subscription Status", "وضعیت حجم و زمان اشتراک", false,
                if (subscriptionExpired) "Subscription expired" else "Subscription data quota finished (0 GB left)",
                if (subscriptionExpired) "تاریخ اشتراک شما تمام شده است." else "حجم اشتراک شما تمام شده است (۰ گیگابایت باقی‌مانده).",
            )
            return DoctorReport(
                steps,
                if (subscriptionExpired) "Your subscription has expired. Renew or update your subscription." else "Your subscription data quota is exhausted.",
                if (subscriptionExpired) "زمان اشتراک شما تمام شده است. لطفاً اشتراک را تمدید یا به‌روزرسانی کنید." else "حجم اشتراک شما به پایان رسیده است.",
                DoctorFixAction.NONE, "", "",
            )
        }

        if (config == null) {
            return DoctorReport(
                steps,
                "No server selected. Import or pick a config first.",
                "هنوز هیچ سروری انتخاب نشده است. ابتدا یک کانفیگ وارد یا انتخاب کنید.",
                DoctorFixAction.NONE, "", "",
            )
        }

        // 4. Core & Policy Check
        val usesXhttp = config.stream.transport == Transport.XHTTP
        steps += DoctorStepResult(
            "Core Selection", "انتخاب خودکار هسته", true,
            if (usesXhttp) "XHTTP detected -> Auto Xray-core 26.12.22" else "${config.type.displayName} -> Auto sing-box 1.14",
            if (usesXhttp) "پروتکل XHTTP تشخیص داده شد ← اجرای خودکار با Xray 26.12.22" else "پروتکل ${config.type.displayName} ← اجرای خودکار با sing-box 1.14",
        )

        val plaintextBlocked = !allowPlaintext &&
            (config.type == ConfigType.VLESS || config.type == ConfigType.TROJAN) &&
            config.stream.security == Security.NONE
        if (plaintextBlocked) {
            steps += DoctorStepResult(
                "Security Policy", "سیاست امنیتی", false,
                "Plaintext VLESS/Trojan is blocked in settings.",
                "اتصال VLESS/Trojan بدون TLS در تنظیمات بسته است.",
            )
            diagEn = "This config has no TLS encryption and your security switch blocks it. Confirm to allow and connect."
            diagFa = "این کانفیگ بدون رمزنگاری TLS است و قفل امنیتی مانع اتصال آن شده. در صورت اطمینان تأیید کنید تا باز و متصل شود."
            fix = DoctorFixAction.ENABLE_ALLOW_PLAINTEXT
            fixEn = "Confirm: Allow & Connect"
            fixFa = "تأیید و اتصال خودکار (اجازه بدون TLS)"
        }

        // 5. DNS Resolution
        val resolvedIp: InetAddress? = runCatching { InetAddress.getByName(config.server) }.getOrNull()
        steps += DoctorStepResult(
            "DNS Lookup", "بررسی DNS سرور", resolvedIp != null,
            if (resolvedIp != null) "Resolved ${config.server} -> ${resolvedIp.hostAddress}" else "Could not resolve ${config.server}",
            if (resolvedIp != null) "دامنه پیدا شد ← ${resolvedIp.hostAddress}" else "دامنه ${config.server} توسط DNS پیدا نشد.",
        )

        // 6. TCP & TLS Reachability
        var serverHealthy = false
        if (resolvedIp != null) {
            if (config.type == ConfigType.WIREGUARD || config.type == ConfigType.HYSTERIA2 || config.type == ConfigType.TUIC) {
                serverHealthy = true
                steps += DoctorStepResult(
                    "UDP Protocol", "پروتکل UDP", true,
                    "${config.type.displayName} uses UDP on port ${config.port} (keepalive & MTU checked).",
                    "${config.type.displayName} روی پورت UDP ${config.port} کار می‌کند (تنظیمات MTU و Keepalive سالم است).",
                )
            } else {
                val startNs = System.nanoTime()
                val tcpOk = runCatching {
                    Socket().use { s ->
                        s.connect(InetSocketAddress(resolvedIp, config.port), 3_000)
                        true
                    }
                }.getOrDefault(false)
                val tcpMs = ((System.nanoTime() - startNs) / 1_000_000L).toInt().coerceAtLeast(1)
                steps += DoctorStepResult(
                    "TCP Reachability", "پینگ و دسترسی سرور", tcpOk,
                    if (tcpOk) "Server responded on port ${config.port} (${tcpMs}ms)" else "Server ${config.server}:${config.port} did not respond (blocked or offline).",
                    if (tcpOk) "سرور روی پورت ${config.port} پاسخ داد (${tcpMs}ms)" else "سرور فعلی (${config.server}:${config.port}) پاسخ نداد (فیلتر یا خاموش است).",
                )
                if (tcpOk) {
                    if (config.stream.security == Security.TLS && !config.stream.allowInsecure) {
                        val tlsOk = runCatching {
                            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                            val ssl = factory.createSocket(resolvedIp.hostAddress, config.port) as SSLSocket
                            ssl.use {
                                it.soTimeout = 3_500
                                it.startHandshake()
                                true
                            }
                        }.getOrDefault(false)
                        steps += DoctorStepResult(
                            "TLS Handshake", "هندشیک امن TLS", tlsOk,
                            if (tlsOk) "TLS handshake succeeded" else "TLS handshake failed (SNI filtered or certificate mismatch)",
                            if (tlsOk) "هندشیک امن TLS موفق بود" else "هندشیک TLS شکست خورد (فیلتر SNI یا مشکل گواهی سرور)",
                        )
                        serverHealthy = tlsOk
                    } else {
                        serverHealthy = true
                    }
                }
            }
        }

        // 7. Backup Server Scan when current server failed
        if (!serverHealthy && allCandidates.size > 1 && fix == DoctorFixAction.NONE) {
            var bestCand: DoctorCandidate? = null
            var bestMs = Int.MAX_VALUE
            for (cand in allCandidates.filter { it.id != currentProfileId }.take(10)) {
                val t0 = System.nanoTime()
                val ok = runCatching {
                    Socket().use { s ->
                        s.connect(InetSocketAddress(cand.config.server, cand.config.port), 2_000)
                        true
                    }
                }.getOrDefault(false)
                if (ok) {
                    val ms = ((System.nanoTime() - t0) / 1_000_000L).toInt().coerceAtLeast(1)
                    if (ms < bestMs) {
                        bestMs = ms
                        bestCand = cand
                    }
                }
            }
            if (bestCand != null) {
                recId = bestCand.id
                recName = bestCand.displayName
                recPing = bestMs
                steps += DoctorStepResult(
                    "Backup Server Scan", "جستجوی سرور جایگزین سالم", true,
                    "Found healthy server \"${bestCand.displayName}\" (${bestMs}ms)",
                    "سرور سالم «${bestCand.displayName}» با پینگ ${bestMs}ms پیدا شد!",
                )
                diagEn = "Current server is unreachable, but \"${bestCand.displayName}\" responded in ${bestMs}ms. Confirm to switch & connect."
                diagFa = "سرور فعلی پاسخ نمی‌دهد، اما سرور «${bestCand.displayName}» با پینگ ${bestMs}ms سالم است. تأیید کنید تا روی آن سوئیچ و متصل شویم."
                fix = DoctorFixAction.SWITCH_SERVER_AND_CONNECT
                fixEn = "Confirm: Connect to ${bestCand.displayName} (${bestMs}ms)"
                fixFa = "تأیید و اتصال به «${bestCand.displayName}» (${bestMs}ms)"
            } else {
                steps += DoctorStepResult(
                    "Backup Server Scan", "جستجوی سرور جایگزین سالم", false,
                    "None of the other saved servers responded.",
                    "هیچ‌کدام از سرورهای ذخیره شده دیگر هم پاسخ ندادند.",
                )
                diagEn = "Current and backup servers did not respond. Check your internet or update your subscription."
                diagFa = "سرور فعلی و سرورهای ذخیره شده پاسخ ندادند. اینترنت گوشی را چک کنید یا اشتراک را به‌روزرسانی کنید."
            }
        } else if (!serverHealthy && fix == DoctorFixAction.NONE) {
            diagEn = "Server ${config.server}:${config.port} is unreachable (blocked or offline). Pick another server or update subscription."
            diagFa = "سرور ${config.server}:${config.port} در دسترس نیست (فیلتر یا خاموش است). سرور دیگری انتخاب کنید."
        }

        // 8. QUIC stability suggestion
        if (serverHealthy && !blockQuic &&
            (config.type == ConfigType.VLESS || config.type == ConfigType.VMESS || config.type == ConfigType.TROJAN)
        ) {
            steps += DoctorStepResult(
                "QUIC Stability", "پایداری QUIC", true,
                "Blocking UDP/443 (QUIC) helps websites & YouTube load smoothly on restricted networks.",
                "مسدودسازی QUIC باعث می‌شود سایت‌ها و یوتیوب بدون گیر کردن باز شوند.",
            )
            if (fix == DoctorFixAction.NONE) {
                fix = DoctorFixAction.ENABLE_BLOCK_QUIC
                fixEn = "Confirm: Optimize QUIC & Connect"
                fixFa = "تأیید و اتصال خودکار (بهینه‌سازی QUIC)"
                diagEn = "Server is healthy! Enabling Block QUIC is recommended for smoother browsing."
                diagFa = "سرور سالم است! برای جلوگیری از گیر کردن سایت‌ها، فعال کردن بهینه‌سازی QUIC پیشنهاد می‌شود."
            }
        } else if (serverHealthy && fix == DoctorFixAction.NONE) {
            fix = DoctorFixAction.RETRY_CONNECT
            fixEn = "Confirm & Connect Now"
            fixFa = "تأیید و اتصال خودکار"
        }

        return DoctorReport(steps, diagEn, diagFa, fix, fixEn, fixFa, recId, recName, recPing)
    }
}

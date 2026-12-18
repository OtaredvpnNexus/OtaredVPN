package io.otared.core.diagnostics

/**
 * v131 (layered connection diagnostics): when egress verification fails, the
 * user used to get a single opaque "server did not respond" alert for the
 * sing-box path. This classifier turns the evidence the service ALREADY has
 * (plus ≤6 s of bounded failure-path probes) into a ranked failure layer with
 * actionable EN + FA messages.
 *
 * Pure logic — no sockets, no Android classes: JVM tests cover every branch.
 * ProbeRecord.ok == null means "not run / skipped", never treated as failure.
 */
enum class FailureLayer {
    ENGINE_STARTUP,
    TUN_NETWORK,
    DNS,
    PROXY_TCP,
    PROXY_TLS,
    MTU_HINT,
    IPV6,
    TRAFFIC_FORWARDING,
    UNKNOWN,
}

data class ProbeRecord(
    val layer: FailureLayer,
    /** true = passed, false = failed, null = skipped / not observed. */
    val ok: Boolean?,
    val detail: String = "",
)

data class DiagnosisReport(
    val primary: FailureLayer,
    val summaryEn: String,
    val summaryFa: String,
    val suggestionEn: String,
    val suggestionFa: String,
) {
    /** One-line alert text: EN first, FA second (project alert convention). */
    fun displayMessage(): String = "$summaryEn · $summaryFa"
}

object DiagnosisClassifier {

    fun classify(probes: List<ProbeRecord>): DiagnosisReport {
        fun by(layer: FailureLayer): ProbeRecord? = probes.firstOrNull { it.layer == layer }
        fun failed(r: ProbeRecord?) = r != null && r.ok == false

        // 1 — the engine itself never came up; downstream probes are meaningless.
        if (failed(by(FailureLayer.ENGINE_STARTUP))) {
            return DiagnosisReport(
                FailureLayer.ENGINE_STARTUP,
                "the VPN engine failed to start — the connection never left the device",
                "موتور VPN راه‌اندازی نشد — اتصال هرگز از دستگاه خارج نشد",
                "check the profile config and the bundled core version; the error above the diagnosis names the startup step",
                "پیکربندی پروفایل و نسخهٔ هسته را بررسی کنید؛ خطای بالای تشخیص، مرحلهٔ راه‌اندازی را نام می‌برد",
            )
        }
        // 2 — TUN never established: routes/VPN network absent.
        if (failed(by(FailureLayer.TUN_NETWORK))) {
            return DiagnosisReport(
                FailureLayer.TUN_NETWORK,
                "the VPN interface (TUN) did not come up — routing never became active",
                "رابط VPN (TUN) بالا نیامد — مسیریابی هرگز فعال نشد",
                "reconnect; if it repeats, toggle the VPN permission or reboot the device (vendor VPN-service quirk)",
                "دوباره وصل شوید؛ اگر تکرار شد، مجوز VPN را یک‌بار لغو/موافق کنید یا دستگاه را ری‌استارت کنید",
            )
        }
        val tcp = by(FailureLayer.PROXY_TCP)
        val tls = by(FailureLayer.PROXY_TLS)
        val dns = by(FailureLayer.DNS)
        val v6 = by(FailureLayer.IPV6)

        // 3 — proxy endpoint unreachable at TCP level (server down / wrong port / firewall).
        val tcpFail = tcp?.takeIf { it.ok == false }
        if (tcpFail != null) {
            return DiagnosisReport(
                FailureLayer.PROXY_TCP,
                "the proxy endpoint refused or timed out at TCP level (${tcpFail.detail})",
                "نقطهٔ اتصال پراکسی در سطح TCP رد شد یا پاسخ نداد (${tcpFail.detail})",
                "the server is down, the port is wrong, or a firewall blocks it — try another profile or re-check the port",
                "سرور خاموش است، پورت اشتباه است یا فایروال مسدود کرده — پروفایل دیگری امتحان کنید یا پورت را بررسی کنید",
            )
        }
        // 4 — TCP fine, TLS broken: cert/SNI/reality-parameter class, or MTU when it times out.
        val tlsFail = tls?.takeIf { it.ok == false }
        if (tlsFail != null) {
            val timedOut = tlsFail.detail.contains("timeout", ignoreCase = true)
            if (timedOut) {
                return DiagnosisReport(
                    FailureLayer.MTU_HINT,
                    "TCP connects but the TLS handshake stalls (timeout) — classic MTU/fragmentation symptom",
                    "TCP وصل می‌شود ولی دست‌دادن TLS معلق می‌ماند (timeout) — نشانهٔ کلاسیک مشکل MTU/قطعه‌بندی",
                    "set the profile MTU to 1380 (then 1280) in settings; also re-check reality/sni parameters if the profile uses them",
                    "MTU پروفایل را در تنظیمات روی 1380 و سپس 1280 بگذارید؛ اگر پروفایل reality دارد، پارامترهای sni/reality را هم بازبینی کنید",
                )
            }
            return DiagnosisReport(
                FailureLayer.PROXY_TLS,
                "the TLS handshake to the proxy failed (${tlsFail.detail})",
                "دست‌دادن TLS با پراکسی شکست خورد (${tlsFail.detail})",
                "check SNI/ALPN and — for REALITY — the pbk/sid/short-id and fingerprint values copied from the panel",
                "SNI/ALPN و — برای REALITY — مقادیر pbk/sid و fingerprint را از پنل بازبینی کنید",
            )
        }
        // 5 — proxy reachable but public DNS does not resolve through the tunnel.
        val dnsFail = dns?.takeIf { it.ok == false }
        if (dnsFail != null && (tcp?.ok == true || tcp == null)) {
            return DiagnosisReport(
                FailureLayer.DNS,
                "the proxy endpoint is reachable but public DNS does not resolve through the tunnel",
                "نقطهٔ اتصال پراکسی در دسترس است ولی DNS عمومی از داخل تونل پاسخ نمی‌دهد",
                "switch the DNS strategy in settings (prefer DoH, or a remote resolver) and reconnect",
                "راهبرد DNS را در تنظیمات عوض کنید (DoH یا رزولور ریموت) و دوباره وصل شوید",
            )
        }
        // 6 — IPv4 path healthy, IPv6 broken: half-broken dual-stack.
        val v6Fail = v6?.takeIf { it.ok == false }
        if (v6Fail != null && dns?.ok == true) {
            return DiagnosisReport(
                FailureLayer.IPV6,
                "IPv4 works through the tunnel but IPv6 does not — half-broken dual-stack routing",
                "IPv4 از تونل کار می‌کند ولی IPv6 نه — مسیریابی دوپشته‌ای ناقص",
                "prefer IPv4 (disable the IPv6 strategy in settings) so sites with AAAA records stop stalling",
                "IPv4 را ترجیح دهید (راهبرد IPv6 را در تنظیمات خاموش کنید) تا سایت‌های دارای AAAA معلق نمانند",
            )
        }
        // 7 — everything probed fine yet verification failed: the server accepts
        // the tunnel but does not forward ordinary internet traffic. Requires at
        // least one REAL endpoint/internet probe — with no endpoint evidence at
        // all the verdict stays honest UNKNOWN.
        val tunnelSideOk = !failed(tcp) && !failed(tls) && !failed(dns)
        val endpointProbed = listOf(tcp, tls, dns, v6).any { it?.ok == true }
        if (tunnelSideOk && endpointProbed) {
            return DiagnosisReport(
                FailureLayer.TRAFFIC_FORWARDING,
                "the tunnel is up and the endpoint answers, but internet traffic is not forwarded",
                "تونل برقرار است و نقطهٔ اتصال پاسخ می‌دهد، ولی ترافیک اینترنت فوروارد نمی‌شود",
                "the server likely has no internet forwarding/NAT or the account data is exhausted — contact the provider or switch profiles",
                "احتمالاً سرور فوروارد/NAT اینترنت ندارد یا حجم حساب تمام شده — با ارائه‌دهنده تماس بگیرید یا پروفایل را عوض کنید",
            )
        }
        // 8 — not enough evidence; say so honestly.
        return DiagnosisReport(
            FailureLayer.UNKNOWN,
            "egress verification failed without a specific layer signature",
            "تأیید خروجی شکست خورد بدون نشانهٔ لایهٔ مشخص",
            "export the debug report from Settings → Debug center and retry after a reconnect",
            "گزارش اشکال‌زدایی را از تنظیمات → مرکز خطایابی بگیرید و پس از یک اتصال دوباره تلاش کنید",
        )
    }
}

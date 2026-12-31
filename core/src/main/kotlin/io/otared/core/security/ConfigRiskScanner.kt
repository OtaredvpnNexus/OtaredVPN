package io.otared.core.security

import io.otared.core.model.ConfigType
import io.otared.core.model.Security
import io.otared.core.model.ServerConfig

enum class RiskLevel { GREEN, YELLOW, RED }

data class RiskFinding(
    val level: RiskLevel,
    val titleEn: String,
    val titleFa: String,
    val detailEn: String,
    val detailFa: String,
)

data class ConfigRiskReport(
    val level: RiskLevel,
    val findings: List<RiskFinding>,
)

/**
 * ConfigRiskScanner & ovpn-audit:
 * Detects plaintext VLESS/Trojan, allowInsecure TLS, and dangerous OpenVPN directives
 * (script-security >= 2, up, down, plugin, route-up) with Green/Yellow/Red severity badges.
 */
object ConfigRiskScanner {

    private val dangerousOvpnDirectives = setOf("up", "down", "plugin", "route-up", "client-connect", "learn-address")

    fun scanServerConfig(config: ServerConfig): ConfigRiskReport {
        val findings = mutableListOf<RiskFinding>()

        if ((config.type == ConfigType.VLESS || config.type == ConfigType.TROJAN) &&
            config.stream.security == Security.NONE
        ) {
            findings += RiskFinding(
                RiskLevel.RED,
                "Plaintext ${config.type.displayName} (No TLS)",
                "اتصال بدون رمزنگاری (${config.type.displayName})",
                "Traffic is sent without TLS/REALITY encryption and can be inspected by intermediaries.",
                "ترافیک بدون رمزنگاری TLS یا REALITY ارسال می‌شود و امنیت پایینی دارد.",
            )
        }

        if (config.stream.allowInsecure) {
            findings += RiskFinding(
                RiskLevel.YELLOW,
                "TLS Certificate Verification Disabled (allowInsecure)",
                "تأیید گواهی TLS غیرفعال است (allowInsecure)",
                "Server certificate is not verified — susceptible to MITM if used on untrusted networks.",
                "گواهی سرور بررسی نمی‌شود؛ فقط در صورت اطمینان کامل از ارائه‌دهنده استفاده کنید.",
            )
        }

        val worst = when {
            findings.any { it.level == RiskLevel.RED } -> RiskLevel.RED
            findings.any { it.level == RiskLevel.YELLOW } -> RiskLevel.YELLOW
            else -> RiskLevel.GREEN
        }
        return ConfigRiskReport(worst, findings)
    }

    fun auditOpenVpn(ovpnText: String): ConfigRiskReport {
        val findings = mutableListOf<RiskFinding>()
        var insideBlock = false
        for (raw in ovpnText.lineSequence()) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) continue
            if (line.startsWith("</")) { insideBlock = false; continue }
            if (line.startsWith("<") && line.endsWith(">")) { insideBlock = true; continue }
            if (insideBlock) continue

            val parts = line.split(Regex("\\s+"))
            val dir = parts[0].lowercase()
            if (dir == "script-security" && (parts.getOrNull(1)?.toIntOrNull() ?: 0) >= 2) {
                findings += RiskFinding(
                    RiskLevel.RED,
                    "Dangerous directive: script-security ${parts.getOrNull(1)}",
                    "دستور خطرناک: script-security ${parts.getOrNull(1)}",
                    "Allows external shell scripts to execute when the OpenVPN tunnel connects.",
                    "اجازه اجرای اسکریپت‌های خارجی هنگام اتصال OpenVPN را می‌دهد (ریسک امنیتی).",
                )
            } else if (dir in dangerousOvpnDirectives) {
                findings += RiskFinding(
                    RiskLevel.RED,
                    "Dangerous directive: $dir",
                    "دستور خطرناک در فایل .ovpn: $dir",
                    "The '$dir' directive can run arbitrary external commands or plugins.",
                    "دستور '$dir' می‌تواند فایل یا کد خارجی اجرا کند.",
                )
            } else if (dir == "cipher" && line.contains("BF-CBC", ignoreCase = true)) {
                findings += RiskFinding(
                    RiskLevel.YELLOW,
                    "Weak legacy cipher (BF-CBC)",
                    "رمزنگاری قدیمی و ضعیف (BF-CBC)",
                    "Blowfish CBC is deprecated; prefer AES-256-GCM or CHACHA20-POLY1305.",
                    "الگوریتم BF-CBC منسوخ شده است؛ بهتر است از AES-256-GCM استفاده شود.",
                )
            }
        }
        val worst = when {
            findings.any { it.level == RiskLevel.RED } -> RiskLevel.RED
            findings.any { it.level == RiskLevel.YELLOW } -> RiskLevel.YELLOW
            else -> RiskLevel.GREEN
        }
        return ConfigRiskReport(worst, findings)
    }
}

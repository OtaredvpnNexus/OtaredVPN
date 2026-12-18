package io.otared.vpn.support

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import io.otared.vpn.BuildConfig
import io.otared.vpn.R
import io.otared.vpn.data.ProfileRepository
import io.otared.vpn.data.SettingsRepository
import io.otared.vpn.engine.ConnectionCoordinator
import io.otared.vpn.engine.EngineController
import io.otared.vpn.engine.OpenVpnEngine
import io.otared.vpn.engine.OvpnState
import io.otared.vpn.engine.ServiceStatus
import io.otared.vpn.engine.WgState
import io.otared.vpn.engine.WireGuardEngine
import java.util.Locale

/**
 * Production Support System (v2.2.0 Sections 10 & 11):
 *  - 12 ready-made structured topics covering every VPN/core/app support flow.
 *  - Builds a safe, redacted message containing ONLY non-sensitive metadata:
 *    USER_ID, APP_VERSION, DEVICE_MODEL, MANUFACTURER, ANDROID_VERSION,
 *    CORE_NAME, PROTOCOL, CONNECTION_STATUS, ERROR_CODE, SELECTED_QUESTION_TYPE,
 *    and optional user description.
 *  - NEVER includes passwords, private keys, UUIDs, tokens, subscription URLs,
 *    raw configs, personal IPs, or sensitive log lines.
 *  - Copies to clipboard and opens the configured support destination (t.me/Otaredwp);
 *    NEVER sends automatically.
 */
object SupportMessages {

    /** Configured official support Telegram handle (preserved from existing app config). */
    const val SUPPORT_TELEGRAM = "Otaredwp"

    /** The 12 production ready-made support topics (Section 10). */
    enum class Topic(val titleRes: Int, val subtitleRes: Int) {
        CONNECTION_ISSUE(R.string.topic_connection_issue_title, R.string.topic_connection_issue_subtitle),
        AUTO_DISCONNECT(R.string.topic_auto_disconnect_title, R.string.topic_auto_disconnect_subtitle),
        SLOW_SPEED(R.string.topic_slow_speed_title, R.string.topic_slow_speed_subtitle),
        CONFIG_IMPORT(R.string.topic_config_import_title, R.string.topic_config_import_subtitle),
        OPENVPN_ISSUE(R.string.topic_openvpn_issue_title, R.string.topic_openvpn_issue_subtitle),
        WIREGUARD_ISSUE(R.string.topic_wireguard_issue_title, R.string.topic_wireguard_issue_subtitle),
        SINGBOX_ISSUE(R.string.topic_singbox_issue_title, R.string.topic_singbox_issue_subtitle),
        DNS_ERROR(R.string.topic_dns_error_title, R.string.topic_dns_error_subtitle),
        BATTERY_ISSUE(R.string.topic_battery_issue_title, R.string.topic_battery_issue_subtitle),
        APP_ISSUE(R.string.topic_app_issue_title, R.string.topic_app_issue_subtitle),
        REQUEST_GUIDANCE(R.string.topic_guidance_title, R.string.topic_guidance_subtitle),
        OTHER(R.string.topic_other_title, R.string.topic_other_subtitle),
    }

    /** Pure, JVM-testable payload for the structured support template. */
    data class SafeSupportSnapshot(
        val userId: String,
        val appVersion: String,
        val deviceModel: String,
        val manufacturer: String,
        val androidVersion: String,
        val coreName: String,
        val protocol: String,
        val connectionStatus: String,
        val errorCode: String,
        val selectedTopicTitle: String,
        val optionalUserMessage: String,
    )

    /**
     * Formats the exact Section 10 support message template and runs strict
     * [SupportRedactor.maskSupportMessage] over the entire output.
     */
    fun formatTemplate(snapshot: SafeSupportSnapshot, persian: Boolean = true): String {
        val cleanUserMsg = snapshot.optionalUserMessage.trim().take(400)
        val raw = if (persian) {
            buildString {
                appendLine("سلام پشتیبانی OtaredVPN")
                appendLine()
                appendLine("شناسه کاربری: ${snapshot.userId}")
                appendLine("نسخه برنامه: ${snapshot.appVersion}")
                appendLine("مدل دستگاه: ${snapshot.deviceModel}")
                appendLine("سازنده دستگاه: ${snapshot.manufacturer}")
                appendLine("نسخه اندروید: ${snapshot.androidVersion}")
                appendLine("هسته فعال: ${snapshot.coreName}")
                appendLine("پروتکل: ${snapshot.protocol}")
                appendLine("وضعیت اتصال: ${snapshot.connectionStatus}")
                appendLine("کد خطا: ${snapshot.errorCode}")
                appendLine("موضوع انتخاب‌شده: ${snapshot.selectedTopicTitle}")
                appendLine()
                appendLine("توضیحات کاربر:")
                append(cleanUserMsg.ifBlank { "-" })
            }
        } else {
            buildString {
                appendLine("Hello OtaredVPN Support")
                appendLine()
                appendLine("User ID: ${snapshot.userId}")
                appendLine("App Version: ${snapshot.appVersion}")
                appendLine("Device Model: ${snapshot.deviceModel}")
                appendLine("Manufacturer: ${snapshot.manufacturer}")
                appendLine("Android Version: ${snapshot.androidVersion}")
                appendLine("Active Core: ${snapshot.coreName}")
                appendLine("Protocol: ${snapshot.protocol}")
                appendLine("Connection Status: ${snapshot.connectionStatus}")
                appendLine("Error Code: ${snapshot.errorCode}")
                appendLine("Selected Topic: ${snapshot.selectedTopicTitle}")
                appendLine()
                appendLine("User Notes:")
                append(cleanUserMsg.ifBlank { "-" })
            }
        }
        return SupportRedactor.maskSupportMessage(raw)
    }

    /** Collects strictly safe, non-secret runtime metadata and builds the redacted message. */
    fun buildMessage(context: Context, topic: Topic, issue: String): String {
        val isPersian = runCatching {
            val loc = context.resources.configuration.locales[0]
            loc.language.equals("fa", ignoreCase = true) || SettingsRepository.language.equals("fa", ignoreCase = true)
        }.getOrDefault(Locale.getDefault().language.equals("fa", ignoreCase = true))

        val (coreName, protocol, connStatus, errCode) = resolveSafeConnectionSnapshot()
        val snapshot = SafeSupportSnapshot(
            userId = runCatching { UserIdManager.getUserId(context) }.getOrDefault("unknown"),
            appVersion = "${BuildConfig.VERSION_NAME} (code ${BuildConfig.VERSION_CODE})",
            deviceModel = Build.MODEL.orEmpty().ifBlank { "unknown" },
            manufacturer = Build.MANUFACTURER.orEmpty().ifBlank { "unknown" },
            androidVersion = "Android ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})",
            coreName = coreName,
            protocol = protocol,
            connectionStatus = connStatus,
            errorCode = errCode,
            selectedTopicTitle = context.getString(topic.titleRes),
            optionalUserMessage = issue,
        )
        return formatTemplate(snapshot, persian = isPersian)
    }

    private data class ConnQuad(
        val coreName: String,
        val protocol: String,
        val status: String,
        val errorCode: String,
    )

    private fun resolveSafeConnectionSnapshot(): ConnQuad {
        val ovpnState = OpenVpnEngine.state.value
        val wgState = WireGuardEngine.state.value
        val sbStatus = EngineController.serviceStatus.value

        return when {
            ConnectionCoordinator.openVpnOwnsSession() || ovpnState == OvpnState.ERROR -> {
                val cause = OpenVpnEngine.lastDisconnectCause.value.name
                val err = when {
                    OpenVpnEngine.authState.value == OpenVpnEngine.AuthState.FAILED -> cause
                    ovpnState == OvpnState.ERROR -> cause
                    else -> "NONE"
                }
                ConnQuad("OpenVPN", "OpenVPN", ovpnState.name, err)
            }
            ConnectionCoordinator.wireGuardOwnsTun() || wgState == WgState.ERROR -> {
                val err = if (wgState == WgState.ERROR) "WG_ERROR" else "NONE"
                ConnQuad("WireGuard", "WireGuard", wgState.name, err)
            }
            else -> {
                val proto = runCatching {
                    ProfileRepository.selectedProfile()?.serverConfig?.type?.displayName
                }.getOrNull() ?: "None"
                val err = if (sbStatus == ServiceStatus.STOPPED && OpenVpnEngine.lastDisconnectCause.value.name != "NONE") {
                    OpenVpnEngine.lastDisconnectCause.value.name
                } else {
                    "NONE"
                }
                ConnQuad("sing-box", proto, sbStatus.name, err)
            }
        }
    }

    /**
     * Opens the configured support chat in Telegram with the redacted message already
     * on the clipboard. Returns false when no Telegram client can handle the link.
     * NEVER auto-sends any message.
     */
    fun openTelegram(context: Context): Boolean {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse("https://t.me/$SUPPORT_TELEGRAM")).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return runCatching { context.startActivity(intent) }.isSuccess
    }
}

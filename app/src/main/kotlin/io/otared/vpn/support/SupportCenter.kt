package io.otared.vpn.support

import android.content.Context
import android.os.Build
import io.otared.vpn.BuildConfig
import java.util.Locale

/**
 * One-line app/device identity for the support & diagnostics reports
 * (Settings → share report, Debug Center APP_INFO stage). Every field is
 * read defensively: a report must NEVER fail because one metadata lookup
 * threw on an exotic device.
 */
object SupportCenter {

    /**
     * "OtaredVPN <versionName> (code <versionCode>) · <manufacturer model> ·
     * Android <release> (sdk <sdk>) · <locale>"
     */
    fun metadataLine(context: Context): String {
        val app = runCatching {
            "OtaredVPN ${BuildConfig.VERSION_NAME} (code ${BuildConfig.VERSION_CODE})"
        }.getOrDefault("OtaredVPN (version unavailable)")
        val device = runCatching {
            "${Build.MANUFACTURER} ${Build.MODEL}".trim().ifBlank { "unknown device" }
        }.getOrDefault("unknown device")
        val android = runCatching {
            "Android ${Build.VERSION.RELEASE} (sdk ${Build.VERSION.SDK_INT})"
        }.getOrDefault("Android (sdk ${Build.VERSION.SDK_INT})")
        // the app's EFFECTIVE locale (the in-app language override applies to
        // the configuration), falling back to the system default
        val locale = runCatching {
            context.resources.configuration.locales[0].toLanguageTag()
        }.getOrDefault(Locale.getDefault().toLanguageTag())
        return "$app · $device · $android · $locale"
    }
}

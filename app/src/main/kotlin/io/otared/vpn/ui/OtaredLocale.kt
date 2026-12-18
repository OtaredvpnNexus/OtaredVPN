package io.otared.vpn.ui

import android.content.Context
import android.content.res.Configuration
import android.os.Build
import android.os.LocaleList
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.os.LocaleListCompat
import io.otared.vpn.data.SettingsRepository
import java.util.Locale

/**
 * v116 (brief item 4): the in-app language switch (en / fa / system). The
 * persisted choice applies to EVERY context — activities, the Application,
 * and the VPN service created without any activity (Quick Tile, sticky
 * restore) — so notifications and strings resolve in the user's language.
 *
 * DataStore is the single source of truth: attachBaseContext runs BEFORE
 * [SettingsRepository.load], so [wrap] reads the language key directly via
 * [SettingsRepository.readLanguageDirect]; [load] refreshes the in-process
 * cache once the settings are loaded; [set] applies a user switch.
 *
 * Android 13+ delegates to LocaleManager (the system per-app locale store
 * persists the value and recreates activities itself); older APIs wrap the
 * context with a localized configuration here.
 */
object OtaredLocale {

    /** In-process cache; null until [load] ran (wrap then reads DataStore directly). */
    @Volatile private var cached: String? = null

    /**
     * attachBaseContext-time wrapper. "system" and Android 13+ (platform
     * per-app locales) return the context unchanged; older APIs get a
     * configuration-context with the persisted locale (and RTL direction for
     * فارسی).
     */
    fun wrap(context: Context): Context = runCatching {
        // v2.1.1 COLD-START FIX: Android 13+ applies per-app locales natively via
        // LocaleManager. Return BEFORE calling readLanguageDirect() to eliminate a
        // synchronous runBlocking DataStore disk read on the Main Thread during attachBaseContext!
        if (Build.VERSION.SDK_INT >= 33) return@runCatching context
        val lang = cached ?: SettingsRepository.readLanguageDirect(context)
        if (lang != "fa" && lang != "en") return@runCatching context // "system" — follow the device language
        val locale = Locale(lang)
        val config = Configuration(context.resources.configuration)
        config.setLocales(LocaleList(locale))
        config.setLayoutDirection(locale)
        context.createConfigurationContext(config)
    }.getOrDefault(context)

    /**
     * v2.9.23 (70): resolve the persisted language once settings are loaded —
     * subsequent attaches (service recreation, activity recreation) use this
     * cache instead of re-reading DataStore on every attach.
     */
    fun load() {
        cached = SettingsRepository.language
    }

    /**
     * Apply a language switch (en | fa | system). The caller persists the
     * choice to DataStore first; this applies the override — Android 13+ via
     * LocaleManager (recreates activities itself), older APIs via the
     * AppCompat delegate, and the next [wrap] covers every other context.
     */
    fun set(context: Context, lang: String) {
        cached = lang
        runCatching {
            if (Build.VERSION.SDK_INT >= 33) {
                val lm = context.getSystemService(android.app.LocaleManager::class.java) ?: return
                if (lang == "system") lm.setApplicationLocales(LocaleList.getEmptyLocaleList())
                else lm.setApplicationLocales(LocaleList.forLanguageTags(lang))
            } else {
                if (lang == "system") AppCompatDelegate.setApplicationLocales(LocaleListCompat.getEmptyLocaleList())
                else AppCompatDelegate.setApplicationLocales(LocaleListCompat.forLanguageTags(lang))
            }
        }
    }
}

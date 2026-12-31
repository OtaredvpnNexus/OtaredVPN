package io.otared.vpn.engine

import android.app.AppOpsManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import android.os.Process
import android.provider.Settings
import io.otared.vpn.data.SettingsRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

data class AutoRunAppEntry(
    val packageName: String,
    val nameEn: String,
    val nameFa: String,
    val categoryFa: String,
)

/**
 * Real App Auto-Run (اپ‌ران) monitor for Android:
 *  - Curated list of 30+ filtered apps in Iran (Social, Messaging, Crypto/Trading, AI, Streaming).
 *  - ALL apps are OFF by default on fresh install (zero surprise connections, 0% idle battery).
 *  - When user enables >= 1 app AND grants Usage Access, monitors foreground app launches ONLY
 *    while the screen is interactive (pauses completely when screen is OFF).
 *  - Automatically connects the active VPN config when the user launches any enabled app.
 */
object AppAutoRunManager {

    val catalog: List<AutoRunAppEntry> = listOf(
        // Social & Messaging
        AutoRunAppEntry("com.instagram.android", "Instagram", "اینستاگرام", "شبکه اجتماعی"),
        AutoRunAppEntry("org.telegram.messenger", "Telegram", "تلگرام", "پیام‌رسان"),
        AutoRunAppEntry("org.thunderdog.challegram", "Telegram X", "تلگرام ایکس", "پیام‌رسان"),
        AutoRunAppEntry("com.whatsapp", "WhatsApp", "واتساپ", "پیام‌رسان"),
        AutoRunAppEntry("com.whatsapp.w4b", "WhatsApp Business", "واتساپ بیزینس", "پیام‌رسان"),
        AutoRunAppEntry("com.twitter.android", "X (Twitter)", "ایکس (توییتر)", "شبکه اجتماعی"),
        AutoRunAppEntry("com.google.android.youtube", "YouTube", "یوتیوب", "ویدیو و استریم"),
        AutoRunAppEntry("com.zhiliaoapp.musically", "TikTok", "تیک‌تاک", "شبکه اجتماعی"),
        AutoRunAppEntry("com.facebook.katana", "Facebook", "فیسبوک", "شبکه اجتماعی"),
        AutoRunAppEntry("com.instagram.barcelona", "Threads", "تردز", "شبکه اجتماعی"),
        AutoRunAppEntry("com.snapchat.android", "Snapchat", "اسنپ‌چت", "شبکه اجتماعی"),
        AutoRunAppEntry("com.discord", "Discord", "دیسکورد", "پیام‌رسان"),
        AutoRunAppEntry("com.reddit.frontpage", "Reddit", "ردیت", "شبکه اجتماعی"),
        AutoRunAppEntry("com.pinterest", "Pinterest", "پینترست", "شبکه اجتماعی"),
        AutoRunAppEntry("com.linkedin.android", "LinkedIn", "لینکدین", "شبکه اجتماعی"),
        // AI Services
        AutoRunAppEntry("com.openai.chatgpt", "ChatGPT", "چت‌جی‌پی‌تی", "هوش مصنوعی"),
        AutoRunAppEntry("com.anthropic.claude", "Claude AI", "کلود AI", "هوش مصنوعی"),
        AutoRunAppEntry("com.google.android.apps.bard", "Google Gemini", "گوگل جمینای", "هوش مصنوعی"),
        AutoRunAppEntry("ai.perplexity.app.android", "Perplexity AI", "پرپلکسیتی", "هوش مصنوعی"),
        // Crypto Exchanges & Trading
        AutoRunAppEntry("com.binance.dev", "Binance", "بایننس", "صرافی و ترید"),
        AutoRunAppEntry("com.bybit.app", "Bybit", "بای‌بیت", "صرافی و ترید"),
        AutoRunAppEntry("com.okinc.okex.gp", "OKX", "اوکی‌ایکس", "صرافی و ترید"),
        AutoRunAppEntry("pro.bingx.app", "BingX", "بینگ‌ایکس", "صرافی و ترید"),
        AutoRunAppEntry("com.coinex.trade.play", "CoinEx", "کوینکس", "صرافی و ترید"),
        AutoRunAppEntry("com.kubi.kucoin", "KuCoin", "کوکوین", "صرافی و ترید"),
        AutoRunAppEntry("net.metaquotes.metatrader5", "MetaTrader 5", "متاتریدر ۵", "صرافی و ترید"),
        AutoRunAppEntry("net.metaquotes.metatrader4", "MetaTrader 4", "متاتریدر ۴", "صرافی و ترید"),
        AutoRunAppEntry("com.tradingview.tradingviewapp", "TradingView", "تریدینگ‌ویو", "صرافی و ترید"),
        // Music & Streaming
        AutoRunAppEntry("com.spotify.music", "Spotify", "اسپاتیفای", "موسیقی و استریم"),
        AutoRunAppEntry("com.soundcloud.android", "SoundCloud", "ساندکلاد", "موسیقی و استریم"),
        AutoRunAppEntry("tv.twitch.android.app", "Twitch", "توییچ", "ویدیو و استریم"),
        AutoRunAppEntry("com.netflix.mediaclient", "Netflix", "نتفلیکس", "ویدیو و استریم"),
    )

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var watchJob: Job? = null
    @Volatile private var lastTriggeredPkg: String? = null
    @Volatile private var lastTriggerTimeMs: Long = 0L

    fun hasUsageAccess(context: Context): Boolean = runCatching {
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            appOps.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), context.packageName)
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), context.packageName)
        }
        mode == AppOpsManager.MODE_ALLOWED
    }.getOrDefault(false)

    fun openUsageAccessSettings(context: Context) {
        runCatching {
            val intent = Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(intent)
        }
    }

    /** Starts or stops the lightweight watcher based on whether any App Auto-Run app is enabled. */
    fun sync(context: Context) {
        val enabled = SettingsRepository.appAutoRunPackages
        if (enabled.isEmpty() || !hasUsageAccess(context)) {
            watchJob?.cancel()
            watchJob = null
            return
        }
        if (watchJob?.isActive == true) return
        val appCtx = context.applicationContext
        watchJob = scope.launch {
            while (isActive) {
                val activeSet = SettingsRepository.appAutoRunPackages
                if (activeSet.isEmpty()) break

                val pm = appCtx.getSystemService(Context.POWER_SERVICE) as? PowerManager
                val interactive = pm?.isInteractive ?: true
                if (!interactive) {
                    delay(12_000L)
                    continue
                }

                val fg = currentForegroundPackage(appCtx)
                if (fg != null && fg in activeSet) {
                    val now = System.currentTimeMillis()
                    val status = ConnectionCoordinator.uiEngineStatus()
                    if (ConnectionCoordinator.decidePrimaryToggle(status) == ConnectionCoordinator.ToggleAction.START &&
                        (fg != lastTriggeredPkg || now - lastTriggerTimeMs > 20_000L) &&
                        VpnService.prepare(appCtx) == null
                    ) {
                        lastTriggeredPkg = fg
                        lastTriggerTimeMs = now
                        EngineLog.step(appCtx, "app-autorun: detected foreground launch of $fg -> auto-connecting VPN")
                        ConnectionCoordinator.startMain(appCtx)
                    }
                } else if (fg != null && fg != appCtx.packageName) {
                    lastTriggeredPkg = null
                }

                delay(2_200L)
            }
        }
    }

    private fun currentForegroundPackage(context: Context): String? = runCatching {
        val usm = context.getSystemService(Context.USAGE_STATS_SERVICE) as? UsageStatsManager ?: return null
        val end = System.currentTimeMillis()
        val events = usm.queryEvents(end - 5_000L, end)
        val ev = UsageEvents.Event()
        var latestPkg: String? = null
        while (events.hasNextEvent()) {
            events.getNextEvent(ev)
            @Suppress("DEPRECATION")
            if (ev.eventType == UsageEvents.Event.ACTIVITY_RESUMED ||
                ev.eventType == UsageEvents.Event.MOVE_TO_FOREGROUND
            ) {
                latestPkg = ev.packageName
            }
        }
        latestPkg
    }.getOrNull()
}

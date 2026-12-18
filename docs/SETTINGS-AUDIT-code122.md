# SETTINGS AUDIT REPORT — OtaredVPN Android (code122)

**متد:** برای هر toggle در UI، زنجیرهٔ کامل UI → Settings State → Persistence (DataStore) → Service → Engine → عملکرد شبکه ردیابی شد (grep تمام مصرف‌کننده‌ها + مطالعهٔ کد مسیرها). هیچ toggleای صرفاً به‌خاطر وجود Switch در UI پیاده‌شده فرض نشد.

## نتیجه: همهٔ toggleهای واقعی UI متصل‌اند؛ یک گزینهٔ مرده حذف شد؛ یک مسیر دفاعی اضافه شد

| # | گزینه (UI) | ریشه (Persistence) | مصرف‌کنندهٔ واقعی (فایل:خط) | عملکرد واقعی | وضعیت |
|---|---|---|---|---|---|
| 1 | TUN MTU | `mtu` (DataStore int) | OtaredVpnService:522 (`mtu=`)، WireGuardEngine:332، `EngineSettings.effectiveMtu` (core، تست واحد) | اعمال مستقیم روی TUN؛ cap 1420 برای WG | REAL — + clamp دفاعی 1280..65535 در load (فیکس ۲) |
| 2 | TUN Stack (system/gvisor/mixed) | `stack` | OtaredVpnService:523، WireGuardEngine:334، SingBoxConfigBuilder (فیلد stack) | stack واقعی sing-box | REAL |
| 3 | IP strategy DNS | `dnsStrategy` | ProfileRepository:252 → builder، WireGuardEngine:335، NetIntelStore.adaptedStrategy | strategy واقعی dns.servers | REAL |
| 4 | Remote DNS | `remoteDns` | ProfileRepository:254، OpenVpnEngine:1990 (fallbackDns)، WireGuardEngine:336 | DNS واقعی داخل تونل | REAL |
| 5 | Direct DNS | `directDns` | ProfileRepository:255، WireGuardEngine:337 | حل آدرس سرور | REAL |
| 6 | Block Ads | `blockAds` | SingBoxConfigBuilder:124 (rule-set DNS) و :219، WireGuardEngine:338 | geosite ads reject واقعی | REAL |
| 7 | Bypass LAN | `bypassLan` | SingBoxConfigBuilder:174 (قبل از QUIC)، WireGuardEngine:339 | CIDRهای private → direct | REAL |
| 8 | Allow apps to bypass VPN | `allowBypass` | OtaredVpnService:1549 | VpnService protection on-demand | REAL |
| 9 | QUIC fallback protection | `blockQuic` | ProfileRepository:253 → builder:187 با gate `quicBlockingApplies` (فقط موتور sing-box) | reject udp/443 → TCP fallback | REAL — محدودیت: برای WG/OVPN کلاینتمد قابل‌مسدودسازی نیست (رمز end-to-end تا سرور) — مستند |
| 10 | Auto reconnect | `autoReconnect` | OtaredVpnService:1232 و :1505، OpenVpnEngine:525، WireGuardEngine | فقط با user-start؛ OFF = بدون هیچ reconnect خودکار | REAL |
| 11 | Per-app VPN (enable/mode/list) | `perAppEnabled/Mode/List` | OtaredVpnService:392-394 (include/excludePackage)، TradingOptimizations:343 | split tunneling واقعی Android | REAL |
| 12 | Subscription auto-update | `subAutoUpdate/Hours` | OtaredApplication:346-348 | stale-check واقعی | REAL |
| 13 | Language / Theme | `language`/`theme` | OtaredLocale:72، MainActivity:61/117، themeState (v120) | UI واقعی (بر اساس طراحی UI است) | REAL (UI feature) |
| 14 | ~~connectMode~~ | `connectMode` | **صفر مصرف‌کننده، صفر UI** | — | **DEAD — حذف شد (فیکس ۱)** |
| 15 | Trading Mode Pro + IPv6 protect + Broker monitor + endpoint | TradeModeRepository | TradeModeEngine:401/519/538-567، TradeIntel:191/208/223، builder (ipv6Protect) | سیاست واقعی + brokerProbe واقعی | REAL |
| 16 | Kill Switch (arm) | `killSwitchArmed` | KillSwitchManager.engage/restore → `SingBoxConfigBuilder.buildKillSwitchConfig` (blackhole reject واقعی) + SessionRestore غیرفعال در حالت blackhole | fail-closed واقعی در محدودهٔ Android | REAL |
| 17 | IP identity lock / policy (alert/restart/blackhole) | TradeModeRepository | TradeModeEngine:539-545، TradeIntel:223، TradingMonitors:557 | تغییر Exit IP → سیاست انتخابی | REAL |
| 18 | Audit gate | `auditGate` | TradeModeEngine:553-567، TradingMonitors (AuditRules) | سیاست audit واقعی | REAL |
| 19 | Event recorder / timeline | SecurityEventLog + ConnectionHistory | OtaredVpnService، OpenVpnEngine، TradeModeEngine (ثبت واقعی رویداد) | timeline تب Traffic از همین‌ها | REAL |
| 20 | Exit IP monitor | EgressWitness (sing-box) + OvpnExitWitness (OpenVPN) | سرویس‌ها؛ تب Traffic نمایش | probe واقعی، Unknown صادقانه | REAL |
| 21 | MTU optimizer | `EngineSettings.effectiveMtu` | core، تست‌شده | cap محافظه‌کارانه WG | REAL |

## فیکس‌های این مرحله (code122)

**فیکس ۱ — حذف `connectMode` مرده:** فیلد در DataStore ذخیره می‌شد ولی نه در UI نمایش داشت، نه هیچ مصرف‌کننده‌ای داشت (enum آن در core هم بی‌استفاده بود). طبق §۳۲ پرامپت، گزینهٔ بدون عملکرد حذف شد: SettingsRepository.kt (فیلد + load + import). رفتار واقعی «خودکار/دستی» در برنامه از طریق SessionRestore (بازیابی session) و BootGuard پوشش داده می‌شود.

**فیکس ۲ — clamp دفاعی MTU در load:** اگر DataStore مقدار خارج از 1280..65535 داشته باشد (نسخهٔ قدیمی/دستکاری)، دیگر به builder نمی‌رسد؛ coerce به بازه. مسیر ورود UI از قبل validate می‌کرد؛ این مسیر load را هم بسته می‌کند.

## تست
۳۰۹ تست واحد core/app — صفر شکست (شامل تست‌های effectiveMtu، builder rules، TransportCompatibility).

## محدودیت‌های واقعی (شفاف)
- Block Ads: فیلترینگ DNS است؛ تبلیغات درون‌اپ/Youtube-هم‌دامنه با DNS قابل‌مسدودسازی کامل نیستند.
- QUIC blocking: فقط برای موتور sing-box (مسیر route داخلی)؛ در WG/OVPN ترافیک end-to-end است.
- Kill switch: تا سقف امکانات Android VpnService (blackhole TUN + غیرفعال‌سازی restore) — معادل WFP ویندوز نیست و ادعایی در این باره وجود ندارد.
- تست دستگاه فیزیکی در این محیط ممکن نیست؛ تایید = تست‌های واحد + ردیابی کد (فایل:خط بالا).

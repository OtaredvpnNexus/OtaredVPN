# Phase 1 — Master Defect Map (OtaredVPN v1.1.1 Code 154)

این سند پیش از اعمال هرگونه تغییر، تمام مشکلات هدف **فاز اول** را با مسیر دقیق فایل، شماره خط در نسخه پایه (Code 154)، علت ریشه‌ای و اثر واقعی روی کاربر مستند می‌کند.

---

## ۱. امنیت لایسنس (License Security — P0)

| شناسه | فایل و خطوط (نسخه پایه Code 154) | علت ریشه‌ای | اثر روی کاربر / پروژه |
|---|---|---|---|
| **P1-LIC-1** | `app/src/main/kotlin/io/otared/vpn/license/LicenseGate.kt` (خط ۱۹)<br>`app/src/test/kotlin/io/otared/vpn/license/LicenseGateKeyContractTest.kt` (خطوط ۱۰، ۱۸، ۴۳ و ۶۶) | کلید لایسنس واقعی (و کلید قدیمی ۸۵کاراکتری) به‌صورت **متن ساده (Plaintext)** داخل کامنت KDoc فایل `LicenseGate.kt` و داخل تست واحد `LicenseGateKeyContractTest.kt` نوشته شده است. تایید محاسباتی نشان داد هش `SHA-256("otared-license-v3:" + key)` دقیقاً با `LICENSE_SHA256` خط ۶۹ مطابقت دارد. | هر فردی با دسترسی به `OtaredVPN-v1.1.1-Full-Source.zip` کلید فعال‌سازی کامل را مستقیماً می‌خواند. همچنین نبود مکانیزم تزریق Digest در زمان بیلد باعث می‌شد تعویض کلید نیازمند دستکاری دستی سورس باشد. |

**اصلاح فاز اول:**
- حذف کامل کلید واقعی و کلید قدیمی از تمام فایل‌های سورس و تست.
- تزریق هش لایسنس در زمان بیلد از طریق `BuildConfig.LICENSE_SHA256` (متغیر محیطی `OTARED_LICENSE_SHA256` یا پراپرتی Gradle، با پیش‌فرض هش فعلی تا زمان اجرای تعویض کلید توسط مالک).
- افزودن متد خالص `matchesAgainstDigest(key, expectedDigestHex)` برای اجرای تمام تست‌های قرارداد بدون قرار دادن کلید تولیدی در سورس تست.
- تدوین برنامه تعویض امن کلید در `docs/LICENSE-ROTATION-PLAN.md`.

---

## ۲. قفل خاموش BootGuard و عدم اتصال SafeModeScreen (P0)

| شناسه | فایل و خطوط (نسخه پایه Code 154) | علت ریشه‌ای | اثر روی کاربر |
|---|---|---|---|
| **P1-BOOT-1** | `app/src/main/kotlin/io/otared/vpn/OtaredApplication.kt` (خطوط ۱۵۲، ۲۱۷–۲۲۱)<br>`app/src/main/kotlin/io/otared/vpn/engine/BootGuard.kt` (خطوط ۳۸–۷۰)<br>`app/src/main/kotlin/io/otared/vpn/ui/MainActivity.kt` (خطوط ۶۱–۷۶) | متد `BootGuard.markLaunch(base)` در هر اجرای پردازش اصلی، شمارنده `attempts` را در `bootguard-state.txt` افزایش می‌دهد؛ اما `BootGuard.markUiAlive(context)` **هیچ فراخوانی‌کننده‌ای در کل پروژه ندارد** و `MainActivity` هیچ‌گاه `BootGuard.safeMode` را بررسی نکرده و `SafeModeScreen` را رندر نمی‌کند. | پس از **۳ بار باز و بسته کردن عادی برنامه ظرف ۳۰ دقیقه**، `BootGuard.safeMode` به‌صورت کاذب `true` می‌شود؛ `OtaredApplication.onCreate()` پیش از بارگذاری `WgTunnelRepository`، `OvpnRepository`، `setupLibbox()` و بایند OpenVPN متوقف می‌شود و کاربر بدون دیدن صفحه SafeMode وارد محیط اصلیِ شکسته می‌شود. |

**اصلاح فاز اول:**
- نمایش `SafeModeScreen` در `MainActivity` هنگامی که `BootGuard.safeMode == true` است (با دکمه‌های «اجرای عادی» متصل به `BootGuard.clearLock` + `startDeferredEngines` و «بازنشانی کارخانه» متصل به `FactoryReset.wipe` + `reloadAfterFactoryReset`؛ بدون دور زدن دروازه لایسنس).
- فراخوانی `BootGuard.markUiAlive(this)` در اولین فریم رندر موفق `MainActivity` در حالت عادی تا اجرای سالم شمارنده را صفر کند.

---

## ۳. عدم قطع اتصال OpenVPN از دکمه اصلی Home (P0)

| شناسه | فایل و خطوط (نسخه پایه Code 154) | علت ریشه‌ای | اثر روی کاربر |
|---|---|---|---|
| **P1-OVPN-HOME-1** | `app/src/main/kotlin/io/otared/vpn/ui/MainActivity.kt` (خطوط ۱۱۵–۱۳۳)<br>`app/src/main/kotlin/io/otared/vpn/ui/home/HomeScreen.kt` (خطوط ۱۴۶، ۲۰۷) | `HomeScreen` وضعیت تجمیعی را از `EngineController.uiStatus` می‌خواند (پس هنگام اتصال OpenVPN دکمه طلایی و متن «قطع اتصال» نمایش می‌دهد)، اما `MainActivity.toggleMainConnection()` وضعیت را از `ConnectionCoordinator.engineStatus()` (صرفاً `serviceStatus` مربوط به sing-box) خوانده و `stopMain()` را صدا می‌زند. | هنگام فعال بودن OpenVPN (`serviceStatus == STOPPED`)، کلیک روی دکمه قطع اتصال در Home به‌جای قطع OpenVPN وارد شاخه `STOPPED -> startMain()` می‌شود؛ در نتیجه یا اصلاً قطع نمی‌شود یا موتور sing-box را روی OpenVPN استارت می‌زند. |

**اصلاح فاز اول:**
- استفاده از `ConnectionCoordinator.uiEngineStatus()` و `ConnectionCoordinator.stopPrimary(this)` در `MainActivity.toggleMainConnection()` و نادیده گرفتن کلیک هنگام `STOPPING` (هم‌تراز با `OtaredTileService` و `OtaredWidgetProvider`).

---

## ۴. باگ MutableStateFlow، flush غیراتمیک و حذف effectiveMtu در ProfileRepository (P1)

| شناسه | فایل و خطوط (نسخه پایه Code 154) | علت ریشه‌ای | اثر روی کاربر |
|---|---|---|---|
| **P1-REPO-1** | `app/src/main/kotlin/io/otared/vpn/data/ProfileRepository.kt` (خطوط ۴۸–۵۳، ۱۲۴–۲۰۶) | `ProfileStore` یک `data class` دارای `MutableList` است. متدهایی مثل `addConfig`، `updateProfile`، `removeProfile` و `updateSubscription` لیست را در جا تغییر داده و سپس `_store.value = current.copy()` صدا می‌زنند؛ به‌دلیل برابری مرجع لیست‌ها، `oldValue == newValue` در `MutableStateFlow` برابر `true` شده و emission حذف می‌شود. | نتایج تست موازی سرورها در `ServersScreen` به‌صورت زنده روی UI نمایش داده نمی‌شود و تا اتمام کل تست (تغییر `testing = false`) فریز می‌ماند؛ تغییرات نام/علاقه‌مندی نیز ممکن است بلافاصله رفرش نشود. |
| **P1-REPO-2** | `app/src/main/kotlin/io/otared/vpn/data/ProfileRepository.kt` (خطوط ۸۳–۹۵) | متد `flush()` برخلاف کامنت خود، مستقیماً `storeFile.writeText(body)` را اجرا می‌کند (بدون نوشتن در `.tmp` و `renameTo`). | کرش حین نوشتن روی دیسک می‌تواند فایل `profiles.json` را خراب کند. |
| **P1-REPO-3** | `app/src/main/kotlin/io/otared/vpn/data/ProfileRepository.kt` (خطوط ۲۰۹–۲۳۰) | متد `buildSingBoxConfigFor()` مقدار خام `SettingsRepository.tunMtu` (پیش‌فرض `9000`) را بدون اعمال `EngineSettings.effectiveMtu(...)` پاس می‌دهد و همچنین `coreLogFile` و `dnsGuardTunnel` را به `EngineSettings` منتقل نمی‌کند. | پروتکل‌های استریم (VLESS/VMess/Trojan) با MTU 9000 اجرا می‌شوند (خطر PMTU Black-hole و توقف پخش ویدیو در YouTube/Instagram)، فایل `core.log` برای VLESS نوشته نمی‌شود و سوییچ `dnsGuard` حالت ترید به بیلدر نمی‌رسد. |

**اصلاح فاز اول:**
- افزودن `revision: Long = 0L` (سازگار با فایل‌های JSON موجود) و کپی لیست در هر emission در `ProfileRepository`.
- تبدیل `flush()` به الگوی اتمیک `.tmp` + `renameTo` (مشابه `OvpnRepository` و `WgTunnelRepository`).
- اعمال `EngineSettings.effectiveMtu(isWireguard = profile.serverConfig.type == ConfigType.WIREGUARD, tunMtuSetting = SettingsRepository.tunMtu)`، `coreLogFile` و `dnsGuardTunnel = TradeModeRepository.dnsGuard` در `buildSingBoxConfigFor()`.

---

## ۵. باگ‌های Watchdog، Auto-Reconnect و لغو اتصال (P1)

| شناسه | فایل و خطوط (نسخه پایه Code 154) | علت ریشه‌ای | اثر روی کاربر |
|---|---|---|---|
| **P1-WD-1** | `app/src/main/kotlin/io/otared/vpn/engine/OtaredVpnService.kt` (خطوط ۱۳۶۵، ۱۴۷۵، ۱۴۸۴، ۱۷۵۹–۱۷۶۶) | وقتی Watchdog قطعی تونل را تشخیص می‌دهد، `stopAndAlert()` متغیر `SettingsRepository.startedByUser = false` را ست می‌کند؛ بلافاصله `scheduleAutoReconnect()` وضعیت را به `RECONNECTING` برده اما بعد از ۲ ثانیه به‌دلیل `!startedByUser` بدون ریست کردن وضعیت به `STOPPED` خارج می‌شود. | پس از قطعی واقعی تونل، بازیابی خودکار انجام نمی‌شود و رابط کاربری برای همیشه در حالت `RECONNECTING` گیر می‌کند. |
| **P1-WD-2** | `app/src/main/kotlin/io/otared/vpn/engine/OtaredVpnService.kt` (خطوط ۱۴۲۹–۱۴۶۴) | در `serviceStop()` متغیر داخلی `status` به `STOPPING` می‌رود ولی بعد از اتمام teardown به `STOPPED` برنمی‌گردد. | اگر نمونه سرویس زنده بماند، `onStartCommand` درخواست اتصال بعدی را به‌دلیل `status != STOPPED` بی‌صدا رد می‌کند. |
| **P1-WD-3** | `app/src/main/kotlin/io/otared/vpn/engine/OtaredVpnService.kt` (خطوط ۱۶۸۴–۱۶۹۴) | در `tunByteCounter()` مقدار اولیه `total = -1L` است؛ اگر تونل کاملاً مرده و `rx + tx == 0` باشد، `total` برابر `-1L` مانده و `null` برمی‌گردد؛ Watchdog با `?: continue` آن را نادیده می‌گیرد. | تونلِ صفر‌بایت‌شده می‌تواند از تشخیص Watchdog فرار کند. |
| **P1-OVPN-REC-1** | `app/src/main/kotlin/io/otared/vpn/engine/OpenVpnEngine.kt` (خطوط ۵۷۰–۵۷۱، ۱۶۶۶–۱۶۹۶) | در `maybeReconnectAfterDrop()` پیش از فراخوانی `connect()` وضعیت روی `OvpnState.PREPARING` تنظیم می‌شود؛ سپس `connect()` در گارد `busy` گیر کرده و فوراً برمی‌گردد. | بازیابی خودکار OpenVPN پس از قطعی ناگهانی همیشه شکست خورده و وضعیت در `PREPARING` قفل می‌شود. |
| **P1-CANCEL-1** | `app/src/main/kotlin/io/otared/vpn/engine/OpenVpnEngine.kt` (خطوط ۱۹۳۸–۲۰۷۱، ۲۱۹۹، ۲۵۵۸–۲۵۸۵)<br>`app/src/main/kotlin/io/otared/vpn/engine/WireGuardEngine.kt` (خطوط ۱۵۶–۴۵۸، ۵۳۴–۵۴۸)<br>`app/src/main/kotlin/io/otared/vpn/engine/ConnectionCoordinator.kt` (خطوط ۱۶۴–۱۸۴) | در هر سه مسیر، پس از عملیات `suspend` فاز `PREPARING` (حل DNS در WG، `remotePrecheck`/`hardResetZombieService` در OVPN، و انتظار توقف در Coordinator) بررسی نمی‌شود که آیا کاربر حین انتظار Disconnect زده است یا نه. همچنین در `OpenVpnEngine.disconnect()` در صورت وجود رابط `tun` خارجی (مودم IWLAN) پس از ۲ ثانیه fallback به `DISCONNECTED` وجود ندارد. | قطع اتصال در ۲ ثانیه اول شروع اتصال می‌تواند نادیده گرفته شود و VPN پس از قطع کاربر ناگهان وصل شود؛ یا OpenVPN در گوشی‌های دارای VoWiFi در `DISCONNECTING` گیر کند. |

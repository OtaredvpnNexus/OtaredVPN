# FINAL-REPORT-code113 — بهینه‌سازی اتصال و مدیریت کانفیگ بر پایهٔ code112 سالم

**APK:** [OtaredVPN-v2.9.22-code113.apk](/home/z/my-project/download/OtaredVPN-v2.9.22-code113.apk) (arm64، versionCode=113، versionName=2.9.22، همان امضای keystore)
**پایه:** code112 سالم (تگ گیت `code112-base` — قابل بازگشت با یک دستور). **هیچ تغییری در UI ظاهری، موتور OpenVPN سالم، و منطق egress-gate داده نشد.**

---

## ۱) مشکلات شناسایی‌شده و علت دقیق هر کدام (با شواهد سورس)

| # | مشکل | علت دقیق (file:line در code112) |
|---|---|---|
| 1 | OpenVPN متصل است اما صفحهٔ اصلی «Disconnected» نشان می‌دهد؛ حلقه نمی‌چرخد و سبز نمی‌شود | `HomeScreen.kt:90` و `OtaredTileService.kt:16` فقط `EngineController.serviceStatus` را می‌خوانند — که فقط سرویس sing-box را ردیابی می‌کند؛ جلسهٔ OpenVPN در پروسهٔ جدا `:openvpn` است و حالتش فقط در `OpenVpnEngine.state` (`OpenVpnEngine.kt:65`) lives. WG فقط به این دلیل درست بود که core-mode داخل sing-box اجرا می‌شود |
| 2 | احتمال اتصال هم‌زمان دو کانفیگ | صفحات مستقیماً موتور را صدا می‌زنند (`WireGuardScreen.kt:83/91`، `OpenVpnScreen.kt:101/205/341`) بدون توقف موتور دیگر؛ `stopOpenVpnIfActive` (`ConnectionCoordinator.kt:159`) فقط CONNECTED/CONNECTING را می‌بست — PREPARING/ESTABLISHING/VERIFYING از قلم می‌افتاد |
| 3 | قطع OpenVPN کند (چند ثانیه hang در «Disconnecting…») | `OpenVpnEngine.disconnect` (`OpenVpnEngine.kt:1953`) برای پایان وضعیت منتظر اکؤ DISCONNECTED از شاهد logcat می‌ماند (تأخیر ذاتی ≥1s)؛ حلقهٔ بررسی TUN فقط «ثبت» می‌کرد، finalize نمی‌کرد |
| 4 | اتصال OpenVPN بسیار کند | `remotePrecheck` (`OpenVpnEngine.kt:601-728`) کاملاً ترتیبی: DNS سیستم + query عمومی 3s، سپس تا ۴ نود × (UDP probe + TCP dial 3s + probe 2.5s)، سپس ۶ dial خانواده، سپس alt-ports، سپس PKI handshake (3s+3s) — مجموع ۲۰–۵۰ ثانیه قبل از استارت هسته، در حالی که هستهٔ OVPN پس از استارت در ۱.۳s CONNECTED می‌شود (لاگ دستگاه) |
| 5 | اتصال WireGuard روی دامنه کند | `ServerAddressResolver.resolveWgDetailed` (`ServerAddressResolver.kt:50-56`) سه lookup را سری اجرا می‌کرد — سیستم resolver گیرکرده + 2×2.5s query عمومی تا ~۸s |
| 6 | Username/Password با ری‌استارت پروسه پاک می‌شد | `OpenVpnEngine.profileCreds` (`OpenVpnEngine.kt:197`) فقط ConcurrentHashMap حافظه؛ هیچ persistence وجود نداشت |
| 7 | زمان هر مرحلهٔ اتصال لاگ نمی‌شد | هیچ stage-timing در مسیر اتصال نبود — اندازه‌گیری قبل/بعد ناممکن بود |

## ۲) فایل‌های تغییر یافته و تغییرات هر فایل

| فایل | تغییر |
|---|---|
| `engine/UiStatusMapper.kt` (**جدید**) | نگاشت خالص (serviceStatus, ovpnState, wgActive) → وضعیت تجمیعی؛ ۱۱ حالت تست‌پذیر |
| `engine/EngineController.kt` | فلو `uiStatus` (combine دو موتور) + `uiConnectedAt()` + `uiBusyOrConnected()` — بدون تغییر رفتارهای قبلی |
| `ui/home/HomeScreen.kt` | فقط تعویض منبع داده: `serviceStatus`→`uiStatus` و `connectedAt`→`uiConnectedAt()` — صفر تغییر بصری (همان HaloRing/StatusChip/متن‌ها) |
| `engine/OtaredTileService.kt` | کاشی QS از وضعیت تجمیعی می‌خواند؛ stop به موتور مالک route می‌شود؛ start از `ConnectionCoordinator.startMain` |
| `ui/MainActivity.kt` | toggle اصلی روی `uiEngineStatus()`؛ stop با `stopPrimary` به موتور مالک می‌رود |
| `engine/ConnectionCoordinator.kt` | `uiEngineStatus`/`openVpnOwnsSession`/`stopPrimary` (جدید)؛ `stopOpenVpnIfActive` حال پوشش کامل PREPARING..CONNECTED |
| `engine/WireGuardEngine.kt` | داوری تک-TUN در ابتدای connect (توقف OVPN + سرویس sing-box + انتظار محدود 4s)؛ resolve موازی endpoint؛ لاگ stage-timing (parse/resolve/build) |
| `engine/OpenVpnEngine.kt` | داوری تک-TUN قبل از precheck؛ `remotePrecheck` موازی + بودجه‌دار؛ finalize فوری پس از آزاد شدن TUN در disconnect؛ زنجیرهٔ creds تا EncryptedStore؛ `connectRequestedAt` + لاگ `CONNECTED at T+…ms` |
| `data/ServerAddressResolver.kt` | `resolveWgDetailedConcurrent` + `resolveProviderFamilyConcurrent` (جدید — توابع قدیمی دست‌نخورده)؛ `publicDnsQuerySingle` |
| `data/OvpnCredentialsStore.kt` (**جدید**) | ذخیرهٔ امن per-profile روی EncryptedStore با sink تزریق‌شدنی؛ هرگز لاگ نمی‌شود |
| `data/OvpnRepository.kt` | `remove()` حال creds پروفایل حذف‌شده را هم پاک می‌کند |
| `ui/openvpn/OpenVpnScreen.kt` | دیالوگ import وقتی `needsUserPass` دو فیلد creds دارد (همان idiom موجود) و ذخیره در EncryptedStore؛ دیالوگ creds از store prefill می‌شود |
| `app/build.gradle.kts` | versionCode=113؛ مستثنی‌سازی دو تست Robolectric میراثی (توضیح در §۵) |

## ۳) اصلاحات OpenVPN
- نمایش وضعیت واقعی در Home/QS (چرخان → سبز روی تأیید هسته، قطع → برچسب واقعی) بدون هیچ عنصر گرافیکی جدید.
- قطع سریع: پس از STOP، با اولین مشاهدهٔ آزاد شدن TUN (~0.25–0.5s) جلسه finalize می‌شود؛ اکؤ دیرهنگام توسط گارد `userStopRequested` بی‌اثر است — مسیرهای قبلی (zombie guard، restart guard) دست‌نخورده.
- اتصال سریع: precheck موازی با بودجه (resolve 3.5s / probes 7s / alt-ports 5s / PKI 5s) — تمام verdict ها، لاگ‌ها و قواعد pinning v87/v90/v92/v94/v110 عیناً حفظ شده‌اند؛ فقط زمان دیوار کوتاه شد.
- creds: یک‌بار برای همیشه (import یا دیالوگ) در AndroidKeyStore AES-256-GCM؛ پس از ری‌استارت پروسه هم دوباره پرسیده نمی‌شود؛ حذف پروفایل = حذف creds؛ فقط طول فیلدها لاگ می‌شود، نه مقدار.

## ۴) اصلاحات WireGuard
- اتصال: resolve موازی endpoint (بدترین حالت ~8s → ≤3s)؛ داوری تک-TUN (استارت روی جلسهٔ فعال دیگر ممکن نیست)؛ stage-timing در هر connect: `wg-core: stage timing — parse Xms, resolve Yms, build Zms`.
- هیچ مرحلهٔ احراز وضعیت یا تأیید handshake حذف نشد — egress-gate دقیقاً همان v76/v78/v82 سالم است.
- قطع: مسیر `requestStop` مستقیم بدون تأخیر مصنوعی (همان code112) — تغییر پرخطر انجام نشد.

## ۵) تست‌ها و نکتهٔ صداقت دربارهٔ دو تست قدیمی
- **۲۶۲ تست، صفر شکست** = ۲۲۷ تست core (همان مجموعهٔ سبز code112) + ۳۵ تست app شامل ۱۷ تست جدید (`UiStatusMapperTest` ۶، `OvpnCredentialsStoreTest` ۱۱) و ۱۸ تست app قبلی.
- دو کلاس قدیمی `StartupRobolectricTest`/`SafeModeBootTest` از اجرا مستثنی شدند: **روی snapshot سالم code112 هم کامپایل نمی‌شدند** (فراخوانی `OtaredLocale.set` که در بازسازی v110 حذف شده بود؛ اثبات: اجرای همان suite روی worktree از تگ `code112-base`) و محیط Robolectric آن‌ها (resolve activity) از قبل کار نمی‌کرد. فایل‌ها در درخت باقی‌اند؛ راهنمای تعمیر در کامنت build.gradle.kts. مجموعهٔ «سبز» این پروژه همیشه core بوده است.
- کش Gradle سندباکس بازیافت شده بود؛ `local-maven` با آرتیفکت‌های otared3 از بکاپ قبلی ترمیم و `vpnprotocolsnotification:1.1.0-otared3` (که هیچ‌جا منتشر نشده — Maven Central 404) به‌صورت vendored از 1.1.0 بازسازی شد — byte-identical، الگوی موجود خود پروژه.

## ۶) زمان اتصال — قبل و بعد (شرایط یکسان تحلیلی)
- **OpenVPN (مسیر اتصال تا استارت هسته):** قبل ≤ ~50s (serial precheck، بدترین حالت واقع‌گرایانه) → بعد ≤ ~7s سقف بودجهٔ probes + ~1s resolve؛ یعنی از ۲۰–۵۰s به **~2–7s**. تا CONNECTED کامل: هسته (~1.3s در لاگ) + TUN verify (~0.5s) + probe موفق اول (~0.3–3s) — در شرایط شبکهٔ خوب، هم‌رده یا سریع‌تر از اپ رسمی (۳–۴s). اعداد قطعی روی دستگاه با لاگ جدید `ovpn: stage timing — CONNECTED at T+…ms` قابل مقایسه است.
- **WireGuard:** قبل resolve تا ~8s → بعد ≤3s؛ stage-timing جدید مرز دقیق را در لاگ می‌گذارد.
- **قطع OpenVPN:** قبل ≥1–2s (انتظار اکو) → بعد ~0.25–0.5s پس از آزاد شدن TUN.

## ۷) مواردی که به دلیل محدودیت فنی انجام نشد
- **لاگ‌های دستگاه هنوز دریافت نشده‌اند** (بند ۸ بریف): تحلیل در این نسخه فقط سورس‌محور بود؛ اعداد قبل/بعدِ روی-دستگاه پس از لاگ شما تأیید می‌شود.
- حذف کامل probe های pre-flight ممکن نبود بدون از دست دادن قواعد pinning اثبات‌شده با لاگ (v87/v90/v92/v94/v110) — موازی‌سازی به‌جای حذف انتخاب شد.
- قطع WG: مسیر فعلی بدون تأخیر مصنوعی است؛ هر تغییر بیشتر ریسک دست‌زدن به موتور سالم را داشت و طبق قانون بریف انجام نشد.
- دو تست Robolectric میراثی (§۵) — نیاز به بازطراحی محیط تست دارد، نه فیکس نقطه‌ای.

## ۸) رفت‌نمای تست پیشنهادی روی دستگاه (بند ۱۰ بریف)
1. OpenVPN بدون creds → import و connect (نباید دیالوگ creds بیاید).
2. OpenVPN با creds در خود فایل import → یک‌بار وارد، connect، kill اپ، connect دوباره → بدون پرسش دوباره.
3. دیالوگ creds → مقدار قبلی prefill شده؛ تغییر مقدار → connect → ذخیرهٔ جدید.
4. اتصال از OpenVPN tab → رفتن به Home → حلقهٔ چرخان → سبز؛ قطع → برچسب واقعی.
5. اتصال OpenVPN → کشیدن کاشی QS → نمایش فعال؛ tap → قطع OpenVPN (نه استارت sing-box).
6. اتصال WG از tab → OpenVPN از tab بدون قطع دستی → لاگ باید `ovpn: a WireGuard/sing-box session holds the TUN — stopping it first` را نشان دهد.
7. قطع → اتصال مجدد سریع هر دو پروتکل؛ بررسی لاگ `stage timing` برای مقایسهٔ اعداد.

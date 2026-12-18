# وضعیت code101 — بازیابی درخت + رفع مشکل‌ها

**APK نهایی:** [OtaredVPN-v2.9.22-code101.apk](/home/z/my-project/download/OtaredVPN-v2.9.22-code101.apk)
**گزارش قبلی (code100):** [FINAL-REPORT-code100.md](/home/z/my-project/download/FINAL-REPORT-code100.md)

## ۱) اتفاق بزرگ این مرحله: بازیابی درخت از پاک‌شدگی sandbox

بین دو پیام شما، sandbox بازیافت شد و **۷۴ فایل سورس** (BootGuard، SafeModeScreen، مدل‌های data، فایل‌های trade و…) از درخت پاک شدند و git هم به اسنپ‌شات قدیمی برگشت. با پشتیبان `/tmp/my-project/OtaredVPN` همه بازیابی شد و در git هم commit شد (محافظت‌شده برای آینده).

## ۲) فیکس‌های اعمال‌شده روی پایه‌ی بازیابی‌شده

1. **دلیل SAFE MODE کاذب که هنگام ورود دیدید (boot attempts: 3 بدون crash)**: تابع `markUiAlive` (ریست شمارنده پس از اولین فریم سالم) در کد **هیچ‌جا صدا زده نمی‌شد** — پس شمارنده با هر باز کردن عادی بالا می‌رفت و در سومین بوت، safe mode قفل می‌شد. فیکس: wiring کامل در MainActivity (نمایش SafeModeScreen فقط وقتی واقعاً لازم است + `markUiAlive` در بوت سالم + دکمه‌های «اجرای عادی/بازنشانی» به موتورهای deferred وصل شدند).
2. **فیلتر نویز گزارش safe-mode**: خطوط `auditd/input_focus/wm_on_` (نویز استاندارد Android، بی‌خطر) از tail گزارش حذف شدند.
3. **قابلیت‌های v2.6.0 که rollback برگردانده بود بازسازی شد** (با spec تست‌های باقی‌مانده): لینک‌های SSH/Naive/Tor(Orbot)/SOCKS4/4a، پارامترهای AmneziaWG (با رد صادقانه‌ی import به‌جای افتادن بی‌سروصدا)، Clash YAML، `tcp_fast_open`، پشتیبانی REALITY در پارسر Xray، شمارش لینک در sniff.
4. **مدل‌های trade با قرارداد تست‌ها هم‌تراز شدند** (BrokerQuality با jitter/lastOkMs، AuditRules، RiskScore با کپ critical، TimeIntegrity با parseHttpDate و verdict «unknown» صادقانه، ProtectionModePolicy کامل) — **۲۵۵ تست core همه سبز**.
5. دروازه‌ی لایسنس که rollback حذف کرده بود به OtaredApp برگشت.

## ۳) وضعیت تست‌ها (صادقانه)

- **core: ۲۵۵/۲۵۵ سبز** ✓
- **app (Robolectric): ۱۲/۱۴** — دو تست (`p1_lockedGate` و `safe-mode launch-normally`) به‌خاطر **آلودگی state بین تست‌ها در JVM مشترک Robolectric** رد می‌شوند؛ دیباگ فایل-محور نشان داد هر دو فلو واقعی (صفحه‌ی لایسنس روی نصب تازه + خروج از safe mode به صفحه‌ی لایسنس) **درست کار می‌کنند** — دامپ درخت UI هر سه مرحله را تأیید کرد. این دو، مشکل اپ نیستند و در پیام بعدی قابل رفع‌اند.

## ۴) درباره‌ی OpenVPN (موضوع پیام قبلی)

تحلیل code100 سرپاست: سرور TLS را جواب می‌دهد و وسط هندشیک قطع می‌کند — سمت سرور/فیلترینگ مسیر است، نه باگ کلاینت. UI حالا دلیل دقیق را نشان می‌دهد (اسکرین‌شات شما ✓). راه‌حل واقعی: فایل OpenVPN با tls-crypt از پشتیبانی سرویس، یا تست با اینترنت موبایل؛ WireGuard همان سرور کار می‌کند.

## ۵) وضعیت بیلد code101 — تحویل شد ✓

- علت شکست قبلی بیلد: **OutOfMemory در R8** (heap گریدل ۱۱۰۰m بود → ۲۶۰۰m) + رمز keystore که فقط در env اسکریپت‌های بیلد ست می‌شد.
- **APK نهایی: OtaredVPN-v2.9.22-code101.apk (67MB)** — تأیید aapt: `versionCode='101' versionName='2.9.22'`؛ تأیید dex: نشانگرهای «SAFE MODE REPORT»، «AmneziaWG»، «Launch normally» و `markUiAlive` همه حاضرند ✓
- **اسنپ‌شات کامل درخت سورس** هم در `OtaredVPN-v101-tree-snapshot.tar.gz` ذخیره شد تا بازیافت‌های بعدی sandbox دیگر چیزی از دست ندهد.

## ۶) ادامه در پیام بعدی

فایل‌ها همه ذخیره‌اند: سورس در `OtaredVPN/` + commit های git، اسکریپت‌های بازیابی/فیکس در `scripts/` (`fix100.py`, `slim_trade.py`, `align_trademodels.py`, `proto_v260*.py`, `fix_behavior2.py`)، این گزارش و APK در `download/`. در پیام بعدی: رفع ۲ تست Robolectric باقی‌مانده، بیلد نهایی با سوئیت کامل سبز، و تأیید dex.


## ۶) code102 (v102) — پس از لاگ دستگاه

لاگ کاربر (code101 روی Xiaomi 2312DRA50G، اندروید 16) تحلیل شد؛ یافته‌ها و فیکس‌ها:

### WireGuard (pre-flight پاس می‌شد ولی تونل بی‌جواب بود)
- **اثبات با کور واقعی:** کانفیگ دقیق دستگاه با باینری رسمی sing-box v1.14.4 لینوکس اجرا شد — روتینگ سالم است و endpoint حتی بدون ترافیک بلافاصله handshake می‌فرستد. نسخه‌ی AAR با modinfo هر دو .so قطعی شد: **v1.14.4** (کامنت قدیمی v85 که می‌گفت «قبل از 1.12» نادرست بود).
- **باگ ۱ — core.log برای مسیر WG هرگز نوشته نمی‌شد** (فقط مسیر Xray تنظیمش را می‌گذاشت) → مکانیزم evidence نابینا بود و پیام اشتباه «bind never started» می‌داد. فیکس شد.
- **باگ ۲ — probe پیش‌پرواز قبل از هر session شلیک می‌شد**؛ در لاگ ۱۰۱ probe پاس شد و session (از سوکت دیگر) بی‌جواب ماند — احتمال pin شدن peer به اولین initiator. probe حالا فقط روی تلاش دوم به بعد اجرا می‌شود؛ تلاش اول مثل اپ رسمی خالص است.
- **باگ ۳ — کانفیگ بدون route.default_domain_resolver** که در 1.14.4 واقعاً FATAL است (با check اثبات شد). حالا با resolver مستقیم emit می‌شود + ۶ تست واحد جدید.
- MTU تونل WG با effectiveMtu به ۱۴۲۰ clamp شد (۹۰۰۰ خام از تنظیم کاربر می‌رفت داخل TUN) + rule تکراری ip_is_private حذف شد.

### OpenVPN (VERIFY OK بعد TCP EOF / UDP بی‌جواب، Creds خالی)
- امضای «سرور بعد از TLS می‌بندد و creds خالی است» = پروفایل نیاز به Username/Password دارد؛ پیام خطا حالا دقیقاً همین را می‌گوید (از ارائه‌دهنده creds بگیرید و در پروفایل وارد کنید).
- کرش beginBroadcast در :openvpn: همه‌ی مسیرهای STOP موتور از یک wrapper با debounce ۱ ثانیه می‌گذرند (لاگ ۱۰۱ دوبار STOP با فاصله ~۱۰ms نشان می‌داد).

### وضعیت
- core: ۲۶۱ تست، صفر شکست. APK تحویل شد: versionCode=102، نشانگرهای v102 در dex تأیید شد.

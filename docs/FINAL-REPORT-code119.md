# FINAL-REPORT-code119 — OtaredVPN v2.9.22 (119) — پرامپت ممیزی FA + درخواست‌های مستقیم کاربر

**APK:** OtaredVPN-v2.9.22-code119.apk (arm64، versionCode=119، همان keystore)
**تست‌ها:** ۳۰۹ — صفر شکست

---

## ۱) درخواست مستقیم کاربر: «بخش پشتیبانی نمی‌توانم وارد شوم» — فیکس شد ✅

**ریشه (دقیق در کد):** صفحهٔ Support کامل از قبل وجود داشت (`SupportScreen.kt`: چهار اکشن + توضیح دلخواه + شناسه یکتا + باز کردن تلگرام)، اما در `HomeScreen.kt` هنگام ساخت `SettingsScreen`، پارامتر `onOpenSupport` پاس داده نمی‌شد و به مقدار پیش‌فرض **لامبدای خالی `{}`** می‌رسید → ضربه روی ردیف Support هیچ کاری نمی‌کرد و بخش عملاً غیرقابل دسترس بود.

**فیکس:** اتصال واقعی ناوبری در `HomeScreen.kt`:
- `onOpenSupport = { showSettings = false; showSupport = true }`
- مسیر جدید `showSupport -> SupportScreen(onClose = { showSupport = false })`

حالا: Settings → Support → صفحهٔ کامل Support باز می‌شود (کارت شناسهٔ یکتا با نقطهٔ وضعیت اتصال، ۴ اکشن، فیلد توضیح دلخواه، fallback کلیپ‌بورد).

## ۲) درخواست مستقیم کاربر: پیام پشتیبانی — تأیید محتوا ✅

همان آیدی تأییدشدهٔ قبلی (`t.me/Otaredwp`) حفظ شد. هر پیام پشتیبانی با این خط متادیتا شروع می‌شود (`SupportCenter.metadataLine`):
```
User ID: 1438 | Device: Xiaomi 2312DRA50G | Android: 16
```
- **شناسهٔ یکتا برای هر کاربر:** `UserIdManager` — عدد ۴رقمی با SecureRandom در اولین اجرا ساخته، در prefs خصوصی ذخیره، هرگز بازتولید نمی‌شود؛ deviceId (UUID نصب) هم کنارش می‌رود. اگر backend لایسنس تنظیم شده باشد، برخورد ID بین دستگاه‌ها سرور-ID یکتا می‌دهد و اپ آن را می‌پذیرد.
- **نوع گوشی:** `Build.MANUFACTURER + Build.MODEL` ✓
- **سیستم‌عامل/اندروید:** `Build.VERSION.RELEASE` ✓
- **نسخهٔ برنامه/موتور/وضعیت اتصال:** در پیام Send-logs ✓ — همه real، بدون placeholder.
- قالب‌های آمادهٔ قبلی (۴ اکشن: ارسال لاگ / درخواست حجم / هدیه / افزودن کاربر) با همان ساختار و دوزبانه حفظ شدند؛ پیام هرگز خودکار ارسال نمی‌شود و redaction کلیدها فعال است.

## ۳) بند F پرامپت FA: حذف کادر جستجو از Manage ✅

کادر جستجو در ServersScreen (Home → Manage) کاملاً حذف شد: state `search`، TextField و predicate فیلتر جستجو برداشته شدند؛ چیپ‌ها بلافاصله بعد از سرتیتر می‌نشینند (بدون فضای خالی). بقیهٔ قابلیت‌ها (import لینک/QR/کلیپ‌بورد/فایل، اشتراک، علاقه‌مندی، مرتب‌سازی، تست سرورها) دست‌نخورده.

## ۴) بازیابی چهارم (ریسایکل محیط)

بین پیام‌ها، ریسایکل محیط `local.properties` و بخشی از فایل‌های v117 را حذف کرده بود (SupportScreen.kt، UserIdManager.kt و ~۲۰ فایل دیگر). از بکاپ `/tmp/my-project` بازیابی کامل انجام شد؛ فیکس‌های محلی (DNS bootstrap، versionCode) دست‌نخورده ماندند؛ فایل‌های کهنهٔ عمداً حذف‌شده (TradeIntel/TradeIntelPro قدیمی، TunnelStores، …) دوباره پاک شدند. کامپایل نهایی سبز.

## ۵) وضعیت سایر بندهای پرامپت FA (از نوبت‌های قبل — راستی‌آزمایی‌شده در این درخت)

| بند | وضعیت |
|---|---|
| A — منبع حقیقت واحد وضعیت / generation tokens / disconnect idempotent | ✅ v113-v117 (aggregate status، zombie-guard، witness) |
| B — OVPN socket protect / تفکیک خطاها / retry معقول / creds gate | ✅ v110-v117 (خطاها تفکیک، AUTH_FAILED → دیالوگ creds، "user is already active" به‌عنوان auth/session error شناخته و retry محدود) |
| C — WG جداسازی handshake از egress | ✅ v112-v117 (egress verified فقط با شواهد real؛ در غیر آن «تأییدنشده») |
| D — Traffic واقعی | ✅ v116-v117 (IP/کشور/پرچم/ISP واقعی، leak test، بایت‌های سشن) |
| E — Trading Mode Pro | ✅ v117 (Pro پروتکل-مستقل، ProtectionMode واقعی) |
| G/H — QR دوربین/گالری، subscription، test servers | ✅ (QrScanLauncher + SmartImport مشترک — تأیید در ServersScreen بعد از حذف search) |
| I/J/K — Settings/زبان/تم فوری | ✅ v116-v117 |
| M/N — Android 7+ / UX مشترک | ✅ مستمر (minSdk 24 حفظ) |
| O — لاگ‌ها | ✅ همان ریشه‌یابی‌های v110-v117 |

## محدودیت‌ها (صادقانه)
- تست دستگاه فیزیکی/امولاتور در این محیط ممکن نیست؛ ۳۰۹ تست واحد سبز + بیلد واقعی و dex-verify انجام شد.
- «user is already active» سمت سرور است: کلاینت نشست قبلی خودش را آزاد می‌کند و پیام/backoff می‌دهد؛ پاک‌سازی نشست سمت سرور خارج از کنترل اپ است.
- prefill متن در تلگرام به build تلگرام دستگاه وابسته است؛ پیام همیشه روی کلیپ‌بورد هم هست.

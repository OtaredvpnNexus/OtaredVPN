# برنامه تعویض امن و سخت‌سازی سیستم لایسنس (License Security & Rotation Plan)

## ۱. خلاصه یافته امنیتی در نسخه پایه (Code 154)

بررسی سورس نسخه `1.1.1 (Code 154)` نشان داد که با وجود طراحی درست هش دامنه‌جدا (`SHA-256("otared-license-v3:" + key)`) و مقایسه زمان-ثابت (`MessageDigest.isEqual`) در `LicenseGate.kt`:
1. **کلید لایسنس واقعی** در کامنت KDoc فایل `LicenseGate.kt` (خط ۱۹) و همچنین در تست واحد `LicenseGateKeyContractTest.kt` (خطوط ۱۰، ۱۸، ۴۳) به‌صورت متن ساده (Plaintext) ثبت شده و در آرشیو عمومی `OtaredVPN-v1.1.1-Full-Source.zip` افشا شده بود.
2. تطابق محاسباتی این کلید با `LICENSE_SHA256` تایید شد (نتیجه بررسی: **کلید افشاشده واقعی است**).
3. کلید ۸۵کاراکتری قدیمی نیز در خط ۶۶ فایل تست باقی مانده بود.

> **قانون امنیتی:** هیچ کلید واقعی یا نمونه نزدیک به کلید تولیدی نباید در کد، کامنت، فایل تست، مستندات یا تاریخچه Git قرار گیرد.

---

## ۲. اصلاحات اعمال‌شده در فاز اول (Hardening)

1. **پاک‌سازی کامل سورس و تست‌ها:** حذف کامل کلید لایسنس تولیدی و کلید قدیمی از `LicenseGate.kt` و `LicenseGateKeyContractTest.kt`.
2. **جداسازی Digest از کد سورس (Build-Time Injection):**
   - فیلد `BuildConfig.LICENSE_SHA256` در `app/build.gradle.kts` تعریف شد و مقدار خود را به‌ترتیب از اولویت‌های زیر می‌خواند:
     1. متغیر محیطی `OTARED_LICENSE_SHA256`
     2. پراپرتی Gradle یا `local.properties` به نام `OTARED_LICENSE_SHA256`
     3. مقدار پیش‌فرض فعلی (صرفاً هش ۶۴کاراکتری، هرگز متن کلید) برای حفظ سازگاری بیلدهای توسعه تا لحظه تعویض کلید توسط مالک.
   - صحت قالب (دقیقاً ۶۴ کاراکتر هگزادسیمال) در زمان بیلد و در `LicenseGate.isConfiguredDigestValid()` اعتبارسنجی می‌شود.
3. **حفظ کامل رفتار امنیتی قفل و UI:**
   - اعتبارسنجی دقیق (`trim()` فقط برای فاصله‌های ابتدا/انتها، حساس به حروف بزرگ و کوچک، مقایسه زمان-ثابت `MessageDigest.isEqual`).
   - قفل پنج‌لایه (`MainActivity`، دکمه اتصال، `ConnectionCoordinator`، `OpenVpnEngine`، `WireGuardEngine`، `OtaredVpnService`، `SessionRestore`) بدون تغییر باقی ماند.
   - ذخیره رمزنگاری‌شده در `EncryptedStore` (AES-256-GCM / AndroidKeyStore) و اعتبارسنجی مجدد در هر راه‌اندازی پردازش حفظ شد.
   - صفحه `LicenseScreen` و انیمیشن تیک سبز `1.9s` صرفاً پس از `ActivateResult.Success` حفظ شد.
4. **تست قرارداد بدون افشای کلید تولیدی:**
   - متد داخلی `LicenseGate.matchesAgainstDigest(key, expectedDigestHex)` اضافه شد تا `LicenseGateKeyContractTest` همه سناریوها (تطابق دقیق، فضای خالی، حذف کاراکتر، تغییر یک کاراکتر، حروف کوچک/بزرگ، کلیدهای سبک قدیمی و خالص بودن matcher) را با یک کلید مصنوعیِ مخصوص تست بررسی کند.

---

## ۳. دستورالعمل گام‌به‌گام تعویض امن کلید لایسنس (Key Rotation Runbook)

هر زمان تصمیم به ابطال کلید افشاشده و صدور کلید جدید گرفتید، دقیقاً مراحل زیر را روی سیستم امن و آفلاین خود انجام دهید:

### گام ۱: تولید کلید جدید با آنتروپی بالا (حداقل ۱۶۰ تا ۱۹۲ بیت)
روی سیستم محلی (مثلاً با PowerShell یا Python — هرگز در چت یا ریپازیتوری ثبت نشود):
```powershell
# تولید کلید امن با CSPRNG (فقط روی سیستم مالک)
$bytes = New-Object byte[] 24
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" # بدون کاراکترهای مشابه 0/O/1/I
$token = -join ($bytes | ForEach-Object { $alphabet[$_ % $alphabet.Length] })
$newKey = "OTA://$token"
# محاسبه Digest دامنه‌جدا برای تزریق در بیلد
$sha = [System.Security.Cryptography.SHA256]::Create()
$digest = ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("otared-license-v3:$newKey")) | ForEach-Object { $_.ToString("X2") }) -join ""
Write-Output "NEW_DIGEST (safe for build env): $digest"
# کلید $newKey را فقط در Password Manager خود ذخیره کنید و چاپ عمومی نکنید!
```

### گام ۲: بیلد نسخه جدید APK با تزریق محیطی (بدون ذخیره کلید در سورس)
```powershell
$env:OTARED_LICENSE_SHA256 = "<64-CHAR-UPPERCASE-HEX-DIGEST>"
$env:OTARED_KEYSTORE = "path\to\private-release.jks"
$env:OTARED_KEYSTORE_PASS = "<password>"
$env:OTARED_KEY_ALIAS = "otared"
$env:OTARED_KEY_PASS = "<key-password>"
.\gradlew.bat :core:test :app:testDebugUnitTest :app:assembleRelease
```

### گام ۳: اثر روی کاربران فعلی هنگام ارتقا (Graceful Invalidation)
- به‌دلیل اینکه `LicenseGate.init()` در هر راه‌اندازی پردازش، کلید ذخیره‌شده در `EncryptedStore` را مجدداً با `BuildConfig.LICENSE_SHA256` مقایسه می‌کند:
  - بلافاصله پس از نصب APK جدید با Digest جدید، کلید افشاشده قدیمی به‌صورت خودکار نامعتبر شده و دستگاه قفل می‌شود (`LicenseScreen` نمایش داده می‌شود).
  - هیچ نیازی به پاک کردن دیتای اپ نیست؛ پروفایل‌ها و تنظیمات کاربر حفظ می‌شوند و با وارد کردن کلید جدید بلافاصله باز می‌شود.

### گام ۴: پاک‌سازی تاریخچه انتشار قبلی
- اگر مخزن GitHub عمومی شده است، آرشیو `OtaredVPN-v1.1.1-Full-Source.zip` قبلی را جایگزین کنید (و تاریخچه Git حاوی کلید افشاشده را در صورت نیاز پاک‌سازی یا کلید را حتماً Rotate کنید؛ صرفاً حذف فایل در کامیت جدید، کامیت‌های قبلی را پاک نمی‌کند).
- فایل اشتباه‌نام‌گذاری‌شده `LICENSE.bin` (که کپی ۵۰ مگابایتی APK بود) را از پوشه انتشار حذف و فایل متنی واقعی `LICENSE` (791 بایت) را جایگزین کنید.

---

## ۴. نقشه راه ارتقای امنیتی لایسنس در فازهای آینده (پیشنهاد معماری)

یک کلید ثابت آفلاین حتی با Digest بدون متن، اگر بین کاربران به اشتراک گذاشته شود قابل استفاده روی همه دستگاه‌هاست و در برابر پچ کردن باینری (Smali/Frida) محدودیت ذاتی دارد. برای امنیت واقعی تجاری در فازهای بعد:
1. **مرحله میانی (آفلاین با امضای دیجیتال Ed25519):** به‌جای تک‌کلید ثابت، کلید عمومی Ed25519 داخل اپ قرار گیرد و مالک برای هر کاربر یک توکن امضاشده حاوی `{userId, expireAt, maxDevices, signature}` صادر کند. (امکان انقضای زمانی و اختصاصی‌سازی بدون نیاز به سرور دائمی).
2. **مرحله پیشرفته (سرورمحور با `LICENSE_BACKEND_URL`):** اتصال `LicenseGate` به سرور صدور/ابطال لایسنس با TLS Pinning، ثبت `deviceId` (موجود در `UserIdManager`) و توکن JWT/Ed25519 با دوره تجدید آفلاین (Grace Period) تا قطعی موقت اینترنت کاربر را قفل نکند.

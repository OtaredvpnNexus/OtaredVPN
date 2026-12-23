<div dir="rtl">

# OtaredVPN — کلاینت پیشرفته VPN برای اندروید

[English README](README.md) | **فارسی**

<p align="center">
  <img src="assets/banners/hero-banner.png" alt="OtaredVPN Banner" width="100%" />
</p>

<p align="center">
  <img src="assets/logo/otaredvpn-logo.png" alt="OtaredVPN Logo" width="84" />
</p>

یک اپلیکیشن مدرن VPN برای اندروید با تمرکز بر پایداری، سرعت، بهره‌وری مصرف باتری و اتصال چندموتوره.

ساخته‌شده با **Kotlin**، **Jetpack Compose** و چرخه حیات ایزوله برای هسته‌های (`sing-box`، `OpenVPN` و `WireGuard`).

> **یادداشت:** نسخه **`2.2.0` (`versionCode = 160`)** به‌عنوان خط انتشار فعلی حفظ شده است. هیچ انتشار یا تغییری به‌صورت خودکار انجام نمی‌شود.

---

## پیش‌نمایش تیزر

<p align="center">
  <a href="assets/banners/otaredvpn-teaser.mp4">
    <img src="assets/banners/otaredvpn-teaser.gif" alt="OtaredVPN Teaser" width="85%" />
  </a>
  <br />
  <sub>برای مشاهده ویدیوی تیزر با کیفیت کامل (<code>assets/banners/otaredvpn-teaser.mp4</code>) روی پیش‌نمایش کلیک کنید.</sub>
</p>

---

## نمای تصویری برنامه (اسکرین‌شات‌های واقعی)

### مدیریت هسته‌های VPN و Coordinator
<p align="center">
  <img src="assets/screenshots/real-engines-showcase.png" alt="OtaredVPN Engine Management" width="100%" />
</p>

### حالت ترید حرفه‌ای (Trade Mode Pro)
<p align="center">
  <img src="assets/screenshots/real-trade-mode-showcase.png" alt="OtaredVPN Trade Mode Pro" width="100%" />
</p>

### ترافیک زنده، تست سرعت و تنظیمات شبکه
<p align="center">
  <img src="assets/screenshots/real-traffic-settings-showcase.png" alt="OtaredVPN Traffic and Settings" width="100%" />
</p>

### پشتیبانی، رابط دوزبانه (فارسی / انگلیسی) و درباره برنامه
<p align="center">
  <img src="assets/screenshots/real-support-about-showcase.png" alt="OtaredVPN Support and Theme Settings" width="100%" />
</p>

### دیاگرام معماری چندموتوره
<p align="center">
  <img src="assets/posters/engine-architecture.png" alt="OtaredVPN Engine Architecture" width="100%" />
</p>

---

## قابلیت‌های کلیدی

- **معماری چندموتوره** — چرخه حیات مستقل و ایزوله برای `sing-box` (`libbox 1.14.x`)، `OpenVPN` (فرآیند مجزای `:openvpn` با OpenVPN 3) و `WireGuard` (endpoint داخل `sing-box`).
- **پشتیبانی گسترده از Import کانفیگ** — لینک‌های اشتراک‌گذاری (`vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, `hysteria://`, `tuic://`, `socks://`, `http://`, `wireguard://`, `wg://`)، فایل‌های `wg-quick` (`.conf`)، فایل‌های `.ovpn`، JSONهای Xray و `sing-box`، فایل‌های Clash/Meta YAML، اشتراک‌ها (base64/plain/gzip/JSON/YAML)، اسکن QR از دوربین/گالری، کلیپ‌بورد و Share Intent.
- **گزینه Allow plaintext VLESS / Trojan** — در نصب تازه به‌صورت پیش‌فرض فعال است و هشدار امنیتی واضح نمایش می‌دهد؛ قابل غیرفعال‌سازی دستی در **مدیریت هسته‌ها ← گزینه‌های پیشرفته هسته**.
- **تشخیص هوشمند تداخل VPN** — تشخیص سرویس فعال خارجی (`TRANSPORT_VPN`) با پنجره مهلت ۱۰ ثانیه‌ای پس از قطع اتصال داخلی برای جلوگیری از هشدارهای کاذب.
- **پشتیبانی از نمایشگرهای High-Refresh-Rate** — تنظیم تطبیقی نرخ تازه‌سازی **60Hz / 90Hz / 120Hz / 144Hz** با رعایت Power Saver و وضعیت حرارتی دستگاه.
- **مدیریت ساختاریافته خطاها** — دسته‌بندی ۱۱گانه خطاها (`EngineErrorCategory`)، تفکیک لغو عمدی کاربر (`USER_CANCELLED`) از خطای واقعی و عدم قفل شدن `Coordinator` در وضعیت `ERROR`.
- **بهینه‌سازی مصرف باتری، CPU و RAM** — پولینگ تطبیقی `TrafficStats` (۱.۵ ثانیه روشن / ۱۰ ثانیه خاموش)، Watchdog سازگار با Doze (`15s / 45s / 60s`)، سقف حافظه برای لاگ‌های OpenVPN (`512` خط) و توقف تایمرهای ۱ هرتز رابط کاربری در پس‌زمینه (`repeatOnLifecycle`).
- **رابط کاربری دوزبانه (فارسی / انگلیسی)** — پشتیبانی کامل از RTL و تم‌های روشن، تیره و سیستم.
- **سیستم پشتیبانی ۱۲ موضوعی** — تولید گزارش عیب‌یابی با ماسک کردن خودکار اطلاعات حساس (`SupportRedactor`).
- **امنیت و حریم خصوصی** — ذخیره‌سازی رمزنگاری‌شده (`AndroidKeyStore` AES-GCM)، عدم ثبت کلید/رمز/UUID در لاگ‌ها و حفظ اعتبارسنجی TLS.

---

## هسته‌های پشتیبانی‌شده

| هسته | نقش | وضعیت (`v2.2.0`) |
|---|---|---|
| **sing-box** (`libbox.aar`, `libbox.so`) | هسته اصلی Proxy و TUN (`VLESS`, `VMess`, `Trojan`, `Shadowsocks`, `Hysteria2`, `TUIC`, `SOCKS`, `HTTP`, `AnyTLS`) | **فعال** |
| **OpenVPN** (`openvpn:1.1.3-otared3`, `libovpn3.so`) | فرآیند مجزای `:openvpn` برای پروفایل‌های `.ovpn` | **فعال** |
| **WireGuard** (`wireguard-go` داخل `sing-box`) | تب اختصاصی WireGuard (`wg-quick` و `wg://` / `wireguard://`) | **فعال** |
| Aether / Psiphon / Tor (Arti) / v2fly | هسته‌های آینده (بدون باینری بسته‌بندی‌شده در `v2.2.0`) | **به‌زودی** |

---

## پروتکل‌ها و ترنسپورت‌های پشتیبانی‌شده

| پروتکل | قابلیت‌ها و ترنسپورت‌ها | هسته |
|---|---|---|
| VLESS | TCP, WebSocket, gRPC, HTTPUpgrade, TLS, REALITY, Vision (`xtls-rprx-vision`), Flow, SNI, ALPN, Fingerprint, IPv4/IPv6 | `sing-box` |
| VMess | Base64 JSON و فرمت URL، TCP, WS, gRPC, HTTPUpgrade, TLS, SNI | `sing-box` |
| Trojan | TCP, TLS, WS, gRPC, SNI, ALPN, Fingerprint | `sing-box` |
| Shadowsocks | SIP002 و Legacy Base64، رمزهای AEAD و 2022-blake3 | `sing-box` |
| Hysteria2 / TUIC | TLS, SNI, ALPN, `mport`, Salamander obfs, `udp_relay_mode`, `pinSHA256` | `sing-box` |
| WireGuard | `wg-quick` `.conf` و `wg://` / `wireguard://`, IPv4/IPv6, AllowedIPs, PersistentKeepalive, DNS, MTU, `reserved` | `WireGuard` (`sing-box`) |
| OpenVPN | پروفایل‌های inline `.ovpn`, UDP/TCP, `tls-crypt`/`tls-auth`, CA/cert/key, user/pass, `keepalive`, سازگاری cipher | `OpenVPN` |

> **محدودیت واقعی ترنسپورت `xhttp`:** هسته `sing-box 1.14` موجود از `xhttp` / `splithttp` پشتیبانی **نمی‌کند**. OtaredVPN این مورد را به‌صورت شفاف با کد `[UNSUPPORTED_TRANSPORT]` گزارش می‌دهد و هرگز کانفیگ `xhttp` را بی‌صدا به `ws`، `grpc` یا `httpupgrade` تبدیل نمی‌کند.

---

## سازگاری اندروید

- **حداقل SDK:** اندروید ۷.۰ (API 24)
- **Target / Compile SDK:** اندروید ۱۵ (API 35)
- **دستگاه تست‌شده در لاگ‌ها:** Xiaomi `2312DRA50G` · اندروید ۱۶ (API 36)
- **معماری بسته‌بندی‌شده (ABI):** `arm64-v8a`
- **نام پکیج:** `io.otared.vpn` (نسخه Debug: `io.otared.vpn.debug`)

---

## نصب

1. فایل `OtaredVPN-v2.2.0-release-installable.apk` (یا `OtaredVPN-v2.2.0-debug.apk` برای تست مستقل) را از بخش Releases دریافت کنید.
2. صحت فایل را با `SHA256SUMS.txt` بررسی کنید.
3. روی دستگاه اندرویدی با معماری `arm64-v8a` نصب کنید.
4. مجوز VPN و (در اندروید ۱۳+) مجوز اعلان را تأیید کنید.
5. کانفیگ یا اشتراک خود را وارد کرده و روی **اتصال (Connect)** بزنید.

برای جزئیات بیشتر به [INSTALLATION.md](INSTALLATION.md) مراجعه کنید. فایل `.aab` مخصوص انتشار در فروشگاه است و مستقیم روی گوشی نصب نمی‌شود.

---

## ساخت از سورس (Build)

پیشنیازها: **JDK 17+** و **Android SDK (`compileSdk 35`)**.

</div>

```bash
./gradlew :core:test :app:testDebugUnitTest
./gradlew :app:assembleDebug
./gradlew :app:assembleRelease
./gradlew :app:bundleRelease
```

<div dir="rtl">

امضای نسخه Release فقط از متغیرهای محیطی (`OTARED_KEYSTORE`, `OTARED_KEYSTORE_PASS`, `OTARED_KEY_ALIAS`, `OTARED_KEY_PASS`) خوانده می‌شود و هیچ keystore یا اطلاعات حساسی در مخزن نگهداری نمی‌شود. جزئیات بیشتر در [BUILD.md](BUILD.md).

---

## مستندات

- [معرفی قابلیت‌ها](docs/features.md)
- [معماری هسته‌ها](docs/engines.md) · [معماری کلی](docs/ARCHITECTURE.md)
- [پروتکل‌های پشتیبانی‌شده](docs/protocols.md)
- [راهنمای عیب‌یابی](docs/troubleshooting.md)
- [راهنمای نصب](INSTALLATION.md) · [راهنمای بیلد](BUILD.md)
- [تغییرات (Changelog)](CHANGELOG.md) · [یادداشت انتشار `v2.2.0`](RELEASE_NOTES_v2.2.0.md)
- [سیاست امنیتی](SECURITY.md) · [حریم خصوصی](PRIVACY.md) · [پشتیبانی](SUPPORT.md)
- [مشارکت](CONTRIBUTING.md) · [منشور رفتاری](CODE_OF_CONDUCT.md)

---

## دریافت لایسنس رایگان و فعال‌سازی برنامه

فعال‌سازی OtaredVPN **کاملاً رایگان** است. کلید لایسنس زیر را با یک کلیک کپی کرده و هنگام اولین ورود داخل برنامه قرار دهید:

</div>

```text
OTA://X9K7M2Q8V6N4P3Z1A5C0D8F2B7L9W4R6
```

<div dir="rtl">

**مراحل فعال‌سازی:**
1. اپلیکیشن **OtaredVPN** را نصب و اجرا کنید.
2. کد لایسنس بالا را کپی کنید (دقت کنید فاصله اضافی ابتدا یا انتها نداشته باشد).
3. در صفحه ورود لایسنس، کلید را در کادر مربوطه Paste کنید.
4. روی دکمه **تأیید / فعال‌سازی** بزنید — برنامه بلافاصله (به‌صورت آفلاین) باز و فعال می‌شود.

---

## کانال رسمی تلگرام و پشتیبانی

برای دریافت مشاوره، آموزش، آخرین نسخه‌ها و ارتباط مستقیم با تیم OtaredVPN در تلگرام همراه ما باشید:

- **کانال تلگرام:** [https://t.me/otaredvpn](https://t.me/otaredvpn) (`@otaredvpn`)
- همچنین از بخش **پشتیبانی (Support)** داخل برنامه (۱۲ موضوع آماده با ماسک کردن اطلاعات حساس) استفاده کنید یا [SUPPORT.md](SUPPORT.md) را ببینید.

---

## مجوز (License)

فایل `LICENSE` موجود در مخزن از مجوز **GPL-3.0** پیروی می‌کند. برای جزئیات حقوقی و بسته‌های شخص ثالث به [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) مراجعه کنید.

</div>

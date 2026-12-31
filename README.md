# ☉ OtaredVPN — v2.2.3

**فارسی (Persian)** | [English](README.en.md)

<p align="center">
  <a href="assets/banners/otaredvpn-v2.2.3-8k-showcase.jpg">
    <img src="assets/banners/hero-banner.png" alt="OtaredVPN v2.2.3 — Windows, Android, macOS, iOS & Linux" width="100%" />
  </a>
</p>

<h3 align="center">
  چهار هسته قدرتمند، یک مغز هوشمند، صفر نشت — اینترنت آزاد با سرعت ۱۲۰ فریم بر ثانیه
</h3>

<p align="center">
  <a href="https://github.com/OtaredvpnNexus/OtaredVPN/releases/tag/v2.2.3">
    <b>دانلود رسمی OtaredVPN v2.2.3 (ویندوز · اندروید · مک · لینوکس)</b>
  </a>
  &nbsp;·&nbsp;
  <a href="assets/banners/otaredvpn-v2.2.3-8k-showcase.jpg">بنر اصلی با کیفیت 8K UHD (7680×4320)</a>
  &nbsp;·&nbsp;
  <a href="https://t.me/otaredvpn">کانال رسمی تلگرام</a>
</p>

---

## لایسنس رایگان فعال‌سازی (Free Offline License)

برای فعال‌سازی کامل اپلیکیشن **OtaredVPN** (موبایل و دسکتاپ) به‌صورت کاملاً رایگان و آفلاین، کد زیر را کپی کرده و در صفحه فعال‌سازی برنامه وارد کنید:

```text
OTA://X9K7M2Q8V6N4P3Z1A5C0D8F2B7L9W4R6
```

> **نکته:** این لایسنس به‌صورت کاملاً آفلاین و با رمزنگاری امن (`SHA-256` + حافظه رمزنگاری‌شده `AndroidKeyStore` / `Windows DPAPI`) بررسی می‌شود و هیچ اطلاعاتی از دستگاه شما به هیچ سروری ارسال نمی‌کند.

---

## دانلود نسخه رسمی `v2.2.3`

| پلتفرم | فایل نصب رسمی | پیش‌نیاز و معماری |
|---|---|---|
| **Windows** | [`OtaredVPN-v2.2.3-Windows-x64-Setup.exe`](https://github.com/OtaredvpnNexus/OtaredVPN/releases/download/v2.2.3/OtaredVPN-v2.2.3-Windows-x64-Setup.exe) | Windows 10 / 11 (64-bit · نصاب رسمی) |
| **Android** | [`OtaredVPN-v2.2.3-Android-arm64.apk`](https://github.com/OtaredvpnNexus/OtaredVPN/releases/download/v2.2.3/OtaredVPN-v2.2.3-Android-arm64.apk) | Android 7.0+ (`arm64-v8a` · امضاشده رسمی) |
| **macOS (Apple Silicon)** | [`OtaredVPN-v2.2.3-macOS-AppleSilicon.zip`](https://github.com/OtaredvpnNexus/OtaredVPN/releases/download/v2.2.3/OtaredVPN-v2.2.3-macOS-AppleSilicon.zip) | macOS 13+ (M1 / M2 / M3 / M4) |
| **macOS (Intel)** | [`OtaredVPN-v2.2.3-macOS-Intel.zip`](https://github.com/OtaredvpnNexus/OtaredVPN/releases/download/v2.2.3/OtaredVPN-v2.2.3-macOS-Intel.zip) | macOS 13+ (x86_64) |
| **Linux** | [`OtaredVPN-v2.2.3-Linux-x64.zip`](https://github.com/OtaredvpnNexus/OtaredVPN/releases/download/v2.2.3/OtaredVPN-v2.2.3-Linux-x64.zip) | Ubuntu / Debian / Fedora (x64) |
| **تأیید اصالت فایل‌ها** | [`SHA256SUMS.txt`](https://github.com/OtaredvpnNexus/OtaredVPN/releases/download/v2.2.3/SHA256SUMS.txt) | هش SHA-256 تمام فایل‌های رسمی |

---

## معماری چهارموتوره هوشمند (`Multi-Engine Architecture`)

<p align="center">
  <img src="assets/posters/concept-multi-engine-architecture.png" alt="OtaredVPN v2.2.3 Multi-Engine Architecture" width="100%" />
</p>

**OtaredVPN** برخلاف کلاینت‌های تک‌هسته‌ای که روی پروتکل‌های جدید یا شبکه‌های فیلترشده گیر می‌کنند، **چهار هسته مستقل و به‌روز** را زیر یک هماهنگ‌کننده واحد (`ConnectionCoordinator`) مدیریت می‌کند؛ در حالت **Auto** بهترین هسته را به‌صورت خودکار انتخاب می‌کند و در حالت **Expert** کنترل کامل را به شما می‌دهد:

| هسته (Core) | نسخه دقیق در `v2.2.3` | پروتکل‌ها و کاربرد دقیق |
|---|---|---|
| **`sing-box`** | **`1.14.11`** (ویندوز/دسکتاپ) · **`1.14.x`** (`libbox` اندروید) | هسته اصلی پرسرعت برای **VLESS REALITY**، **VMess**، **Trojan**، **Shadowsocks 2022**، **Hysteria2**، **TUIC**، **AnyTLS**، **SOCKS5** و **HTTP** با مسیریابی مستقیم سایت‌های ایرانی (`.ir`) |
| **`Xray-core`** | **`26.12.22`** (`xray.exe` و `libxray.so`) | پشتیبانی نیتیو از **VLESS XHTTP / SplitHTTP** (با حفظ `extra` و `x_padding_bytes`)، **REALITY**، **Vision** و DNS امن `DoH` عبوری از تونل بدون نشت محلی |
| **`WireGuard`** | **`wireguard-go`** (`sing-box` Endpoint اختصاصی) | تب اختصاصی وایرگارد برای فایل‌های `.conf` و لینک‌های `wg://` با **PersistentKeepalive** خودکار، اتصال زیر ۱ ثانیه و کنترل مستقیم قطع/وصل و ترافیک زنده |
| **`OpenVPN`** | **`2.7.10`** (ویندوز با درایور `WinTun`) · **OpenVPN3** (پروسه مجزای `:openvpn` در اندروید) | تب اختصاصی `.ovpn` (UDP/TCP، `tls-crypt`، `tls-auth`) با محافظت امنیتی سخت‌گیرانه (`--script-security 0` و مسدودسازی کامل دستورهای مخرب) |

---

## کلاینت واقعی (`Bring Your Own Config`) + دکتر اتصال هوشمند و ترید مود پرو

<p align="center">
  <img src="assets/posters/concept-byoc-doctor-ai.png" alt="OtaredVPN Bring Your Own Config + AI Connection Doctor + Trade Mode Pro" width="100%" />
</p>

**OtaredVPN هیچ سروری نمی‌فروشد و هیچ ترافیکی را از سرور واسطه عبور نمی‌دهد.** شما مالک ۱۰۰٪ کانفیگ خود هستید؛ هر لینک یا سابسکریپشنی (`vless://`، `vmess://`، `trojan://`، `ss://`، `hy2://`، `tuic://`، `anytls://`، فایل `.conf` وایرگارد، فایل `.ovpn`، JSON، Clash YAML یا QR Code) را وارد کنید تا OtaredVPN با حداکثر پایداری آن را اجرا کند.

---

### ۱. دکتر اتصال هوشمند آفلاین (`AI Connection Doctor`) — فقط بزن تا خودش وصلت کند!
> **«دیگه لازم نیست بدونی DNS چیه یا چرا کانفیگ وصل نمیشه؛ فقط روی Connection Doctor بزن!»**

- وقتی کانفیگی وصل نمی‌شود، **دکتر اتصال هوشمند محلی** بدون نیاز به اینترنت ابری و بدون ارسال هیچ داده‌ای به بیرون، ۶ لایه شبکه را به‌صورت دقیق آزمایش می‌کند: **DNS، پورت TCP، هندشیک TLS/REALITY، ساعت سیستم، انقضای سابسکریپشن، تداخل با VPN دیگر و سازگاری هسته**.
- علت دقیق قطعی را به **زبان ساده فارسی** توضیح می‌دهد و با **یک کلیک** (تغییر خودکار هسته به `Auto / Xray / sing-box`، اصلاح پورت یا انتخاب سالم‌ترین سرور) اتصال را برقرار می‌کند.

### ۲. ترید مود پرو (`Trade Mode Pro`) — سپر امنیتی تریدرهای ایران
> **«حساب بایننس، بای‌بیت و پراپ‌فرم شما ارزش یک لحظه نشت IP را ندارد.»**

- **قفل IP خروجی (`Exit IP Lock`):** IP سالم تأییدشده شما را قفل می‌کند؛ کوچک‌ترین تغییر ناگهانی (`IP Drift`) را لحظه‌ای تشخیص می‌دهد.
- **نگهبان کشورهای تحریمی (`Sanctioned Country Guard`):** اگر IP خروجی متعلق به کشور تحریم‌شده در صرافی‌ها/پراپ‌فرم‌ها باشد، پیش از باز کردن صرافی هشدار قرمز می‌دهد و اجازه نشت نمی‌دهد.
- **پایش زنده تأخیر صرافی از داخل تونل:** پینگ واقعی `Binance`، `Bybit`، `OKX`، `BingX`، `CoinEx` و `FTMO` را از داخل خود تونل VPN می‌سنجد تا فیلترینگ ISP هرگز باعث قطعی یا Failover کاذب نشود.
- **Kill Switch واقعی و پایدار:** در صورت افت ناگهانی تونل یا تغییر IP، ترافیک را روی blackhole قفل می‌کند تا IP واقعی شما حتی برای یک میلی‌ثانیه هم لو نرود.

### ۳. ترافیک حرفه‌ای و بنچ‌مارک واقعی (`Pro Traffic & Benchmark Suite`)
- **تست سلامت و نشت IP از ۱۰ منبع جهانی:** بررسی همزمان IPv4 و IPv6، کشور واقعی، درصد سلامت IP، درصد ریسک و درصد نشت (در تست واقعی `v2.2.3`: **`0%` نشت و `IPv6Leak = False`**).
- **بنچ‌مارک واقعی سرعت:** اندازه‌گیری واقعی سرعت دانلود، آپلود، پینگ و جیتر از سرورهای Cloudflare.
- **تست واقعی دسترسی سرویس‌ها:** آزمایش یک‌کلیکی دسترسی به **سرویس‌های هوش مصنوعی** (Gemini، ChatGPT، Claude، Perplexity، Grok)، **صرافی‌ها** و **شبکه‌های اجتماعی** (Telegram، YouTube، Instagram، X، TikTok).

### ۴. اپ‌ران (`App Auto-Run`) — اتصال خودکار فقط وقتی نیاز دارید
- در تب **اپ‌ران** می‌توانید انتخاب کنید هر زمان مثلاً **تلگرام، اینستاگرام، بایننس، متاتریدر یا کروم** را باز کردید، OtaredVPN به‌صورت خودکار متصل شود.
- در نصب اولیه **همه برنامه‌ها خاموش هستند** (صفر مصرف اضافی CPU و باتری) و کنترل کامل در دست شماست.

### ۵. تجربه کاربری لوکس و روان **۱۲۰ فریم بر ثانیه (120 FPS)**
- قفل‌گشایی کامل نرخ **120 FPS** در تمام انیمیشن‌های دسکتاپ ویندوز و پشتیبانی از نمایشگرهای **90Hz / 120Hz / 144Hz** در اندروید (با مصرف `~34 MB` رم و `0.00%` CPU در حالت متصل و پایدار!).
- دو حالت **ساده (`Simple`)** و **حرفه‌ای (`Expert`)**، دو تم **روشن عاجی-طلایی** و **تاریک Obsidian + Champagne Gold**، فونت فارسی **ایران‌سنس پرو (IRANSansX)**، راست‌به‌چپ کامل (`RTL`) و افکت‌های صوتی قابل خاموش‌کردن.

---

## تصاویر واقعی محیط برنامه (اندروید و دسکتاپ)

### مدیریت موتورهای مستقل (`sing-box` · `Xray` · `WireGuard` · `OpenVPN`)
<p align="center">
  <img src="assets/screenshots/real-engines-showcase.png" alt="OtaredVPN Multi-Engine Management" width="100%" />
</p>

### ترید مود پرو (محافظت صفر-نشت برای ترید و صرافی‌ها)
<p align="center">
  <img src="assets/screenshots/real-trade-mode-showcase.png" alt="OtaredVPN Trade Mode Pro" width="100%" />
</p>

### مانیتور ترافیک، بنچ‌مارک و تنظیمات
<p align="center">
  <img src="assets/screenshots/real-traffic-settings-showcase.png" alt="OtaredVPN Traffic and Settings" width="100%" />
</p>

### پشتیبانی دوزبانه، سانسور خودکار لاگ و شخصی‌سازی تم
<p align="center">
  <img src="assets/screenshots/real-support-about-showcase.png" alt="OtaredVPN Support and Theme" width="100%" />
</p>

---

## تغییرات و باگ‌های رفع‌شده در نسخه `v2.2.3`

- **رفع باگ امنیتی بحرانی (`P0`) در OpenVPN ویندوز:** مسدودسازی ۲۰ دستور اجرای اسکریپت/پلاگین در `.ovpn` و الزام `--script-security 0`.
- **رفع باگ Kill Switch در Trade Mode:** قفل blackhole (`127.0.0.1:9`) پس از قطع اضطراری ناشی از `IP Drift` یا کشور تحریمی دیگر توسط ریست پروکسی خنثی نمی‌شود.
- **رفع نشت DNS در هسته Xray (`26.12.22`):** انتقال DoH از `https+local://` به `https://` عبوری از داخل تونل پروکسی (و محدود کردن `localhost` فقط به دامنه‌های `.ir`).
- **رفع پروب صرافی در Pre-Trade Audit:** عبور کامل تست تأخیر بروکر از داخل پروکسی فعال VPN.
- **حذف آسیب‌پذیری وابستگی (`High CVE`):** ارتقای `YamlDotNet` به `18.1.2` (`0` آسیب‌پذیری شناخته‌شده).
- **سانسور خودکار IP عمومی سرور در لاگ‌ها (`SupportRedactor`)** و کلید رمزنگاری تصادفی `0600` در لینوکس/مک.
- **پشتیبانی کامل از `extra` و `x_padding_bytes` در VLESS XHTTP** و رفع Race Condition در `AppAutoRunMonitor`.
- **ارتقای انیمیشن دسکتاپ ویندوز به 120 FPS** برای حرکت کاملاً روان و بدون لگ.

---

## پشتیبانی و اطلاعیه‌ها
- **کانال رسمی تلگرام:** [@otaredvpn](https://t.me/otaredvpn) · **پشتیبانی:** [@Otaredwp](https://t.me/Otaredwp)
- **اطلاعیه‌های مجوز هسته‌های متن‌باز همراه (`sing-box`، `Xray-core`، `OpenVPN`، `Wintun`):** [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)

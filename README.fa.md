<div dir="rtl">

# ☉ OtaredVPN — نسخه v2.2.3

[English](README.md) | **فارسی (Persian)**

<p align="center">
  <a href="assets/banners/otaredvpn-v2.2.3-8k-showcase.jpg">
    <img src="assets/banners/hero-banner.png" alt="OtaredVPN v2.2.3" width="100%" />
  </a>
</p>

<h3 align="center">
  چهار هسته قدرتمند · دکتر اتصال هوشمند آفلاین · ترید مود صفر-نشت · انیمیشن روان ۱۲۰ فریم بر ثانیه
</h3>

<p align="center">
  <a href="https://github.com/OtaredvpnNexus/OtaredVPN/releases/tag/v2.2.3">
    <b>دانلود رسمی OtaredVPN v2.2.3</b>
  </a>
  &nbsp;·&nbsp;
  <a href="assets/banners/otaredvpn-v2.2.3-8k-showcase.jpg">بنر 8K UHD (7680×4320)</a>
  &nbsp;·&nbsp;
  <a href="https://t.me/otaredvpn">کانال رسمی تلگرام</a>
</p>

---

## لایسنس رایگان فعال‌سازی (Free Offline License)

روی دکمه **Copy** در گوشه کادر زیر کلیک کنید و کد را داخل برنامه **OtaredVPN** (موبایل یا دسکتاپ) جای‌گذاری کنید تا به‌صورت رایگان و کاملاً آفلاین فعال شود:

</div>

```text
OTA://X9K7M2Q8V6N4P3Z1A5C0D8F2B7L9W4R6
```

<div dir="rtl">

---

## دانلود نسخه رسمی `v2.2.3`

| پلتفرم | فایل نصب رسمی | پیش‌نیاز |
|---|---|---|
| **Windows** | [`OtaredVPN-v2.2.3-Windows-x64-Setup.exe`](https://github.com/OtaredvpnNexus/OtaredVPN/releases/download/v2.2.3/OtaredVPN-v2.2.3-Windows-x64-Setup.exe) | Windows 10 / 11 (64-bit) |
| **Android** | [`OtaredVPN-v2.2.3-Android-arm64.apk`](https://github.com/OtaredvpnNexus/OtaredVPN/releases/download/v2.2.3/OtaredVPN-v2.2.3-Android-arm64.apk) | Android 7.0+ (`arm64-v8a` · امضاشده) |
| **macOS (Apple Silicon)** | [`OtaredVPN-v2.2.3-macOS-AppleSilicon.zip`](https://github.com/OtaredvpnNexus/OtaredVPN/releases/download/v2.2.3/OtaredVPN-v2.2.3-macOS-AppleSilicon.zip) | macOS 13+ (M1/M2/M3/M4) |
| **macOS (Intel)** | [`OtaredVPN-v2.2.3-macOS-Intel.zip`](https://github.com/OtaredvpnNexus/OtaredVPN/releases/download/v2.2.3/OtaredVPN-v2.2.3-macOS-Intel.zip) | macOS 13+ (x86_64) |
| **Linux** | [`OtaredVPN-v2.2.3-Linux-x64.zip`](https://github.com/OtaredvpnNexus/OtaredVPN/releases/download/v2.2.3/OtaredVPN-v2.2.3-Linux-x64.zip) | Linux x64 |
| **تأیید اصالت** | [`SHA256SUMS.txt`](https://github.com/OtaredvpnNexus/OtaredVPN/releases/download/v2.2.3/SHA256SUMS.txt) | هش SHA-256 تمام فایل‌ها |

---

## معماری چهارموتوره هوشمند

<p align="center">
  <img src="assets/posters/concept-multi-engine-architecture.png" alt="معماری چهارموتوره OtaredVPN" width="100%" />
</p>

- **`sing-box 1.14.11`:** هسته اصلی برای VLESS REALITY، VMess، Trojan، Shadowsocks 2022، Hysteria2، TUIC، AnyTLS و عبور مستقیم سایت‌های ایرانی (`.ir`).
- **`Xray-core 26.12.22`:** پشتیبانی نیتیو از VLESS XHTTP / SplitHTTP (همراه با `extra` و `x_padding_bytes`)، REALITY، Vision و DoH عبوری از تونل بدون نشت محلی.
- **`WireGuard`:** تب اختصاصی `.conf` و `wg://` با PersistentKeepalive و ترافیک زنده.
- **`OpenVPN 2.7.10` / OpenVPN3:** تب اختصاصی `.ovpn` با WinTun و سخت‌سازی امنیتی `--script-security 0`.

---

## کلاینت واقعی + دکتر اتصال هوشمند آفلاین (`AI Connection Doctor`)

<p align="center">
  <img src="assets/posters/concept-byoc-doctor-ai.png" alt="کلاینت BYOC و دکتر اتصال هوشمند OtaredVPN" width="100%" />
</p>

### دکتر اتصال هوشمند آفلاین — فقط بزن تا خودش عیب را پیدا کند و وصلت کند!
- **بررسی ۶ لایه شبکه بدون نیاز به اینترنت ابری:** بررسی خودکار DNS، پورت TCP، هندشیک TLS/REALITY، ساعت سیستم، انقضای سابسکریپشن، تداخل با VPN دیگر و سازگاری هسته.
- **توضیح دقیق به فارسی ساده:** به‌جای خطاهای گنگ، دقیقاً می‌گوید مشکل از سرور است، از هسته است یا از شبکه، و با **یک کلیک** مشکل را اصلاح و اتصال را برقرار می‌کند.
- **ترید مود پرو (Trade Mode Pro):** قفل IP خروجی، نگهبان کشورهای تحریمی، پایش تأخیر صرافی از داخل تونل و **Kill Switch واقعی**.
- **ترافیک حرفه‌ای و بنچ‌مارک:** تست ۱۰ منبعه سلامت و نشت IP (`0%` نشت)، بنچ‌مارک Cloudflare و تست دسترسی به AI، صرافی‌ها و شبکه‌های اجتماعی.

---

## تصاویر واقعی محیط برنامه (دسکتاپ ویندوز و موبایل اندروید)

### محیط واقعی دسکتاپ ویندوز
<p align="center">
  <img src="assets/screenshots/real-windows-desktop.png" alt="محیط واقعی ویندوز OtaredVPN" width="100%" />
</p>

### محیط واقعی اندروید (مدیریت موتورها، ترید مود، ترافیک و پشتیبانی)
<p align="center">
  <img src="assets/screenshots/real-engines-showcase.png" alt="مدیریت موتورها در اندروید" width="100%" />
</p>
<p align="center">
  <img src="assets/screenshots/real-trade-mode-showcase.png" alt="ترید مود پرو در اندروید" width="100%" />
</p>
<p align="center">
  <img src="assets/screenshots/real-traffic-settings-showcase.png" alt="ترافیک و تنظیمات در اندروید" width="100%" />
</p>
<p align="center">
  <img src="assets/screenshots/real-support-about-showcase.png" alt="پشتیبانی و تم در اندروید" width="100%" />
</p>

---

## باگ‌های رفع‌شده در `v2.2.3`
- رفع باگ امنیتی `P0` در OpenVPN ویندوز (مسدودسازی ۲۰ دستور اسکریپت/پلاگین + `--script-security 0`).
- رفع خنثی‌شدن Kill Switch در Trade Mode پس از `DisconnectAsync()`.
- رفع نشت DNS محلی در Xray و عبور کامل پروب صرافی در Pre-Trade Audit از پروکسی VPN.
- ارتقای `YamlDotNet` به `18.1.2` (`0` آسیب‌پذیری)، سانسور IP سرور در لاگ‌ها و قفل‌گشایی انیمیشن‌های **120 FPS** در ویندوز.

---

- **تلگرام رسمی:** [@otaredvpn](https://t.me/otaredvpn) · **پشتیبانی:** [@Otaredwp](https://t.me/Otaredwp)
- **مجوز هسته‌های متن‌باز همراه:** [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)

</div>

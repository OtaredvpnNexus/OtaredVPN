# OtaredVPN

کلاینت VPN اختصاصی Android با موتور **sing-box v1.14.4** (libbox) — سریع، پایدار، مینیمال.

- **UI**: Jetpack Compose، تم تاریک/روشن، فارسی (RTL) + انگلیسی، فونت Vazirmatn، دکمه اتصال دایره‌ای با حلقه نورانی نرم.
- **پروتکل‌ها**: VLESS/VMess/Trojan/Shadowsocks/SOCKS/HTTP/Hysteria2/TUIC/WireGuard + Reality/TLS/utls/ws/grpc/httpupgrade/h2.
- **اشتراک**: سازگار کامل با پنل سنایی (3x-ui) — base64/plain/JSON، هدر userinfo، dedup هوشمند، بروزرسانی بدون تکرار.
- **حالت‌ها**: Fastest / Automatic / Manual با پروب واقعی (latency+jitter+loss).
- **شبکه**: TUN (gvisor/mixed)، Split Tunneling (include/exclude)، DNS leak-safe (DoH از تونل + resolver مستقیم سرور)، rebind خودکار روی تعویض شبکه، Strict Route.
- **امنیت**: URL اشتراک در AndroidKeyStore AES-GCM، بدون لاگ اسرار، راستی‌آزمایی SHA-256 و امضا در بروزرسانی.
- **مجوز**: GPL-3.0 (سازگار با sing-box GPLv3). مستندات: `docs/`.

## نسخه فعلی

**V1.1.1** (versionCode 153) — نسخه انتشار عمومی. تاریخچه کامل تغییرات: `RELEASE_NOTES.md`.

## نسخه‌های اندروید پشتیبانی‌شده

- حداقل: **Android 7.0 (API 24)**
- تست‌شده روی: Android 16 (Xiaomi/HyperOS) — گزارش‌های دستگاه واقعی در `docs/`
- معماری: **arm64-v8a** (APK منتشرشده)؛ سایر ABI از منبع قابل ساخت است

## پروتکل‌ها و موتورها

| موتور | نقش | وضعیت |
|---|---|---|
| sing-box (OT) | موتور پیش‌فرض و عملیاتی — VLESS/VMess/Trojan/SS/WG/Hysteria2/TUIC | عملیاتی ✓ |
| OpenVPN | پروفایل‌های ovpn (UDP/TCP، failover بند، تشخیص تداخل تک‌کاربره) | عملیاتی ✓ |
| WireGuard | تونل اختصاصی wg + هسته sing-box | عملیاتی ✓ (سلامت data-plane وابسته به provisioning سمت سرور است) |
| AETHER / PSIPHON / AUTO | هسته‌های آینده | «به‌زودی» — قابل انتخاب نیستند، موتور فعال را عوض نمی‌کنند |

## ساخت از منبع

پیش‌نیازها: JDK 21، Android SDK (compileSdk 35)، حداقل 4GB RAM برای R8.

```bash
./gradlew :app:assembleRelease        # APK امضاشده (نیازمند keystore — بند امنیت پایین)
./gradlew :app:bundleRelease          # AAB
./gradlew :app:testDebugUnitTest      # ۷۲ تست واحد
```

امضای release از متغیرهای محیطی خوانده می‌شود (`OTARED_KEYSTORE`, `OTARED_KEYSTORE_PASS`, `OTARED_KEY_PASS`, `OTARED_KEY_ALIAS`) — **فایل keystore در این مخزن منتشر نمی‌شود** (`.gitignore`). برای debug بدون امضا:

```bash
./gradlew :app:assembleDebug
```

وابستگی‌های محلی: `local-maven/` (همه چیز داخل مخزن است؛ نیازمند دانلود از اینترنت نیست جز وابستگی‌های Maven عمومی).

## نصب

1. APK را از Releases بگیرید و امضای آن را با `apksigner verify --print-certs` چک کنید.
2. نصب کنید؛ اجازه VPN (dialup سیستم) و در Android 10+ اجازه نوتیفیکیشن را بدهید.
3. کانفیگ را import کنید (فایل/QR/لینک share) یا از اشتراک استفاده کنید؛ Connect بزنید.

## محدودیت‌های شناخته‌شده (صادقانه)

- **WireGuard data-plane**: اگر سرور، peer را با تونل-IP دیگری re-provision کند، handshake پاسخ می‌شود ولی ترافیک برنمی‌گردد (AllowedIPs سمت سرور). تشخیص خودکار داخل اپ است — کانفیگ را از ارائه‌دهنده تازه کنید.
- **تشخیص تک‌کاربره در WireGuard**: پروتکل WG مکانیزم سمت-سرورِ قابل‌اتکا برای «اتصال روی دستگاه دیگر» ندارد؛ اپ پیام نادرست نمایش نمی‌دهد (محدودیت پروتکل، نه اپ).
- **AETHER/PSIPHON/AUTO**: در این نسخه فعال‌سازی ندارند (Coming Soon).
- تست‌های استرس/طولانی (۱۰×/۵۰×/۱۰۰× connect-disconnect، سشن‌های چندساعته) نیازمند دستگاه واقعی هستند — چارچوب لغو/نسل‌بندی سشن در کد سیم‌کشی شده و ۷۲ تست واحد قفلش می‌کنند.

## امنیت

- کلید خصوصی WG/رمزها/توکن‌ها هرگز در لاگ نمی‌روند (فقط fingerprint 8-hex).
- اشتراک و اعتبارها در EncryptedStore (AndroidKeyStore AES-GCM).
- PendingIMMUTABLE برای ویجت؛ receiver ویجت `exported=false`؛ Tile فقط با `BIND_QUICK_SETTINGS_TILE`.
- keystore امضا فقط با متغیر محیطی — بدون credential در مخزن.

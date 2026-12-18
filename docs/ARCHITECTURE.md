# OtaredVPN — معماری فنی

## نمای کلی

OtaredVPN یک کلاینت VPN اختصاصی برای Android است که روی موتور **sing-box v1.14.4** (از طریق `libbox` ساخته‌شده با gomobile) سوار شده است. معماری دو لایه‌ای طراحی شده تا در آینده نسخه Desktop با هسته مشترک ممکن باشد:

```
┌───────────────────────────────────────────────┐
│  app/ (Android)                               │
│   ui/        Compose UI (fa RTL / en LTR)     │
│   engine/    OtaredVpnService + libbox bridge │
│   data/      repositories, EncryptedStore     │
│   update/    update checker (manifest+sha256) │
│   qr/        CameraX + ZXing scanner          │
├───────────────────────────────────────────────┤
│  core/ (pure Kotlin — قابل استفاده در Desktop)│
│   parser/    vless/vmess/trojan/ss/socks/http │
│              /hysteria2/tuic + wg-quick conf  │
│   builder/   SingBoxConfigBuilder → JSON 1.14 │
│   subscription/  پارسر اشتراک + merge/dedup   │
│   net/       TcpServerProber + ServerSelector │
└───────────────────────────────────────────────┘
```

## چرا sing-box و نه Xray-core؟

- sing-box v1.14.4 همه پروتکل‌های موردنیاز را پوشش می‌دهد: VLESS/VMess/Trojan/Shadowsocks/SOCKS/HTTP/WireGuard/Hysteria2/TUIC + Reality + TLS + uTLS + همه Transport‌ها (ws, grpc, http, httpupgrade).
- libbox یک API بومی (JNI) کامل برای VPNService ارائه می‌کند: `CommandServer` برای چرخه حیات سرویس و `CommandClient` برای استریم وضعیت/ترافیک/لاگ — دقیقاً همان مدل مصرف‌شده در SFA (مرجع رسمی).
- Xray-core فقط transport `xhttp` را دارد که sing-box ندارد؛ این حالت در پارسر با خطای صریح اعلام می‌شود (بدون حذف بی‌صدا).
- معیار «لایه مستقل موتور»: تمام تولید کانفیگ و پارس در `core/` است؛ فقط `engine/` به libbox وابسته است. افزودن موتور دیگر = افزودن یک پیاده‌سازی دیگر از همان قرارداد.

## جریان اتصال واقعی (Connect)

1. UI → `MainActivity.startVpnFlow()`: درخواست مجوز `VpnService` (یک‌بار).
2. `OtaredVpnService` به‌صورت Foreground اجرا می‌شود؛ `Libbox.setup(...)` یک‌بار در اپلیکیشن.
3. `CommandServer(handler, platformInterface).start()` — موتور Go آماده می‌شود.
4. `startOrReloadService(configJson, override)` — کانفیگ JSON تولیدشده توسط `SingBoxConfigBuilder` به موتور داده می‌شود (اعتبارسنجی واقعی داخل موتور؛ خطاها به Alert تبدیل می‌شوند).
5. موتور inbound `tun` را می‌سازد → `PlatformInterface.openTun()` → `VpnService.Builder.establish()` → ترافیک واقعی از تونل عبور می‌کند.
6. `autoDetectInterfaceControl(fd) = protect(fd)` برای جلوگیری از حلقه ترافیک موتور.
7. وضعیت/ترافیک/لاگ از استریم `CommandClient` (grpc داخلی) به UI می‌رسد — **آمار واقعی تونل، نه نمایشی**.
8. قطع: `closeService()` + `close()` + بستن fd + توقف سرویس — آزادسازی کامل منابع.

## DNS و جلوگیری از نشت

- `dns-remote`: DoH (https/1.1.1.1) با detour از تونل → کوئری‌های DNS از پورت 53 داخل تونل hijack می‌شوند (`action: hijack-dns`).
- `dns-direct`: UDP مستقیم فقط برای حل آدرس خود سرور (شکستن حلقه).
- `dns-system`: رزرو سیستم. ساختار DNS از **فرمت جدید sing-box 1.14** استفاده می‌کند (فرمت legacy در 1.14 حذف شده).

## Split Tunneling

از `OverrideOptions.includePackage / excludePackage` موتور استفاده می‌شود و به `VpnService.Builder.addAllowedApplication/addDisallowedApplication` هم اعمال می‌گردد.

## مدیریت شبکه

`DefaultNetworkMonitor` با `registerDefaultNetworkCallback` تغییر Wi-Fi↔دیتا را می‌گیرد؛ مونیتور اینترفیس libbox نام اینترفیس را به موتور می‌دهد و `commandServer.resetNetwork()` سوکت‌ها را rebind می‌کند — بدون حلقه بی‌نهایت (فقط رویداد واقعی سیستم).

## مجوزها و منابع استفاده‌شده

| مؤلفه | مجوز | نحوه استفاده |
|---|---|---|
| sing-box / libbox (وابستگی زمان اجرا) | GPLv3 | ساخت از سورس با tags رسمی؛ هیچ کدی کپی نشده |
| Kotlin/Jetpack Compose/AndroidX | Apache-2.0 | کتابخانه استاندارد |
| ZXing Core | Apache-2.0 | دیکود QR |
| CameraX | Apache-2.0 | پیش‌نمایش دوربین |
| Vazirmatn | SIL OFL 1.1 | فونت فارسی/لاتین |
| مطالعه معماری: SFA، v2rayNG، Hiddify | GPLv3 | فقط تحلیل الگو؛ کد نویسنده اصلی است |

این پروژه خودش تحت **GPL-3.0** منتشر می‌شود (سازگار با وابستگی GPLv3 موتور).

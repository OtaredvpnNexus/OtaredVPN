# گزارش تست OtaredVPN — v1.0.0 (محیط سندباکس)

تاریخ: 2026-11-15 · محیط: Linux x86_64، 2 هسته، 4GB RAM — بدون دستگاه/امولاتور Android

## ۱) تست‌های واحد ماژول core — 23/23 PASS ✔

پوشش: پارس لینک VLESS (plain/Reality+Vision/ws/grpc)، VMess (base64 JSON و URL)، Trojan (ws/TLS)، Shadowsocks (plain SIP002، whole-base64 legacy، obfs plugin، cipher نامعتبر→خطای دقیق)، SOCKS5، HTTP، Hysteria2 (salamander+up/down)، TUIC (bbr)، WireGuard (فایل wg-quick + خطای فیلد مفقود)، اشتراک (base64/plain/dedup/merge/hدر userinfo/خطای بلند)، پروب سرور (TCP latency/jitter/loss + score ترکیبی).

## ۲) اعتبارسنجی کانفیگ تولیدی با موتور واقعی — 15/15 PASS ✔

`sing-box check` نسخه 1.14.4 رسمی روی خروجی SingBoxConfigBuilder برای: vless-tcp، vless-reality، vless-ws-tls، vless-grpc، vmess-ws، vmess-tls-tcp، trojan-ws، trojan-tcp، ss-gcm، ss-obfs (plugin_opts)، socks5، http، hysteria2، tuic، wireguard (endpoints). سه اشکال واقعی در این مرحله کشف و رفع شد (فرمت DNS جدید 1.14، default_domain_resolver به‌جای rule حذف‌شده، plugin_opts جدا برای SS).

## ۳) بیلد واقعی

- libbox.aar از سورس sing-box v1.14.4 با gomobile رسمی (sagernet v0.1.13) + NDK r28c — موفق، هر دو ABI.
- APK Release: بیلد Gradle واقعی با AGP 8.7.3/Kotlin 2.0.21/Compose — نتیجه در فایل تحویلی.

## ۴) چیزی که در سندباکس تست نشد (صادقانه)

- **اتصال واقعی از تونل روی دستگاه Android**: سندباکس دستگاه/امولاتور ندارد؛ therefore اتصال/عبور ترافیک/سوئیچ Wi-Fi→دیتا/Kill Switch عملی اجرا نشده‌اند. زنجیرهٔ کد (CommandServer→openTun→Builder) مستقیماً روی قرارداد تأییدشدهٔ libbox 1.14.4 و مرجع SFA نوشته شده و کانفیگ‌ها با موتور واقعی validate شده‌اند، اما «اتصال واقعی روی گوشی» باید توسط شما یک‌بار تست شود.
- تست RAM/CPU بلندمدت، تغییر زبان روی دستگاه، و مقیاس‌پذیری رابط روی نسخه‌های مختلف Android (minSdk 24 تا 35 هدف‌گذاری شده؛ روی 24–28 مسیرهای legacy با شرط نسخه پوشش داده شده).

## وضعیت پشتیبانی پروتکل‌ها

| پروتکل | وضعیت |
|---|---|
| VLESS (+Reality/Vision/ws/grpc/httpupgrade) | Supported — config validated by real engine |
| VMess | Supported — config validated |
| Trojan | Supported — config validated |
| Shadowsocks (+obfs/v2ray-plugin) | Supported — config validated |
| SOCKS5 / HTTP | Supported — config validated |
| Hysteria2 | Supported — config validated |
| TUIC | Supported — config validated |
| WireGuard (conf file) | Supported — config validated |
| xhttp transport | NOT supported (Xray-only) — خطای صریح |

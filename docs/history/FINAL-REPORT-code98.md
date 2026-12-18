# گزارش نهایی v98 (code 98) — تحلیل لاگ 97 و رفع کامل + بازیابی سندباکس (2026-11-24)

## ۱) علت اصلی مشکل اتصال چه بود؟
لاگ 97 دو چیز را ثابت کرد:
- **کرش SIGABRT رفع شده است** (فیکس safe-list فایل 97 جواب داد — فقط کرش قدیمی ساعت ۰۰:۳۰ در crash buffer بود).
- **علت باقی‌مانده همان احراز هویت خالی است**: هسته هنوز با `Creds: UsernameEmpty/PasswordEmpty` (خط 09:53:29.132 لاگ) احراز می‌کند. TLS روی همه endpoint ها VERIFY OK می‌شود و سرور بعد از handshake با creds خالی اتصال را می‌بندد (TCP EOF ~۳۰۰ms؛ UDP سکوت → KEEPALIVE_TIMEOUT در ۴۰s). کتابخانه tim06 هرگز `provide_creds` را صدا نمی‌زند و این هسته فایل auth-user-pass را هم نمی‌خواند.
- زنجیره‌ی متن موتور (withCredentials → pinRemoteText → compat → Ovpn3Minimal) خط‌به‌خط بررسی شد و همه‌ی transform ها نظرات (#) را حفظ می‌کنند؛ مارکرها بعد از withCredentials حاضرند. دو نقطه‌ی کور باقی بود: وضعیت برگشتی provide_creds (نادیده گرفته شده بود) و تایین لحظه‌ی تزریق در constructor.

## ۲) کدام خطوط لاگ؟
- `Creds: UsernameEmpty/PasswordEmpty` (09:53:29.132) — علت نهایی.
- `VERIFY OK: depth=0, /CN=*.iranmehr.ir` → `TCP recv EOF` (09:53:11.463 و تکرار روی 8080/5212) — سرور بعد از TLS با auth خالی می‌بندد.
- `core did not respond — failing honestly (… TCP REACHABLE (dial only — silent (EOF)))` (09:53:46.778) — failover و watchdog سالم‌اند.
- نبود کرش جدید در buffer (فقط ۰۰:۳۰ قدیمی) — فیکس کرش v97 تأیید شد.

## ۳) کدام فایل‌ها اصلاح شدند؟
- **AAR کتابخانه** → `openvpn:1.1.3-otared3` (تزریق دوم هوک در ابتدای `run()` + لاگ وضعیت `ClientAPI_Status`؛ دامپ `Configuration:` همچنان حذف) و `basevpnprotocols:1.1.0-otared3` (safe-list). هر دو در `OtaredVPN/local-maven`.
- **OpenVpnEngine.kt**: لاگ تشخیصی creds-gate / مارکرهای embed شده / مارکرهای متن تحویلی + فیلتر گزارش برای خطوط `Creds:` و `OtaredCredsHook`.
- **OtaredCredsHook.java / AarPatcher.java / patch-aar-v97.sh** (scripts/aar-patch): هوک ارتقایافته.
- **OpenVpnConfParser.kt / Ovpn3Minimal.kt**: مارکرهای base64 (از 97، حفظ شد).
- بازیابی خسارت بازیافت سندباکس (فایل‌های untracked حذف‌شده): ConfigSniffer، ImportDiagnostics، SessionClock، کل پکیج core.trade (۱۵ واحد)، core.net additions (ConnectionDiagnostics، TransportCompatibility، NetIntel/NetworkLearning، TradeHealth/TradeModeStatus)، core/builder (ServerAddressRewriter)، XrayJsonParser/JsonConfigParser، app/traffic (TrafficAnalyzer، LiveQualityMonitor)، صفحات UI (HomeScreen، TrafficScreen، OpenVpnScreen، WireGuardScreen، EmptyState، UiComponents)، فیلدهای مدل WG (allowedIps/persistentKeepalive/dnsServers)، فیلد DNS/PersistentKeepalive در WireguardConfParser، دیکودر QR حالت تاریک (InvertedLuminanceSource).
- سایر موتورها (VLESS/VMess/Trojan/SS/WG/sing-box) فقط در حد بازسازی API به حالت قبل بازگشتند — منطق اتصال آن‌ها دست نخورد.

## ۴) چه تغییراتی در کد؟
هوک v98: `ALOAD 0, ALOAD 0, GETFIELD configuration, INVOKESTATIC provide` در ابتدای `run()` (قبل از setConfig/connect) + در constructor؛ هوک وضعیت برگشتی را لاگ می‌کند: `provide_creds called (confLen=…, username chars=…, cached) → error=… status=… message=…`.
موتور v98: سه لاگ تشخیصی دقیق + فیلتر capture. نسخه versionCode=98، وابستگی‌ها به otared3.

## ۵) آیا مشکل واقعاً برطرف شده؟
- کرش SIGABRT: **بله — به‌طور ساختاری** (dex نهایی: صفر `new android/os/RemoteCallbackList`، ۲ OtaredSafeCallbackList).
- اتصال OpenVPN: تمام مکانیزم‌های سمت دستگاه تأیید شده‌اند (تزریق هوک در dex = ۲ نقطه؛ مارکرها تا نقطه‌ی تحویل با تست JVM پین شدند) اما **نتیجه‌ی نهایی روی شبکه‌ی ایران نیاز به لاگ بعدی دارد**. لاگ 98 سه شاهد قطعی می‌دهد: خط `OtaredCredsHook: provide_creds called (…) → error=…`، خط هسته `Creds: Username/Password` (دیگر Empty نیست) و سپس `ASSIGN_IP → Session is ACTIVE`. اگر بعد از creds واقعی باز `AUTH_FAILED` بیاید، یعنی رمز/اشتراک سمت سرور — که دیگر باگ برنامه نیست.

## ۶) نتیجه Build و تست
- بیلد سرد کامل: موفق (BUILD DONE) — core تست‌ها + Robolectric: **۱۰۲ تست، ۰ خطا** (شامل ۹ تست ConfigSniffer و ۳ تست CredsMarkers).
- badging: versionCode=98 ✓ · امضای انتشار OK ✓ · dex: hook-call=2، safe-list=2، android-callbacks=0 ✓.
- تست اتصال واقعی روی دستگاه: در سندباکس دستگاه ندارد — با لاگ بعدی نتیجه قطعی می‌شود.
- همه‌ی کارها در git commit شد (ضد بازیافت).

## خروجی‌ها
- `download/OtaredVPN-v2.9.22-code98.apk` — نصب مستقیم روی 97
- `download/FINAL-REPORT-code98.md` (همین گزارش) — `download/TEST-REPORT.md` (سابقه)
- اسکریپت‌ها: `scripts/aar-patch/patch-aar-v97.sh` (otared3)، `scripts/build-98.sh`

# گزارش نهایی — مقایسه تاریخی، بازیابی WireGuard و ریشه‌یابی OpenVPN (code103)

## A. گزارش مقایسه تاریخی (code100 vs code103)

مرجع تاریخی `OtaredVPN-v2.9.22-code100.apk` پیدا شد و بازرسی شد:

- **کلاس‌های دِکس:** code100 دقیقاً همان معماری فعلی را دارد — `WireGuardEngine`، `OpenVpnEngine`، `BootGuard`، `ConnectionCoordinator`، `EngineLog`، `WgHandshakeProbe` همگی در دِکس code100 حاضرند. کامیت a57a24e قدیمی‌تر از code100 است (مقایسه مرجع، خود APK بود).
- **کتابخانه‌های نیتیو:** `lib/arm64-v8a/libbox.so` در code100 **دقیقاً همان اندازه‌ی نسخه‌ی فعلی (59,778,832 بایت)** و همان sing-box **v1.14.4** است (modinfo هر دو .so). هیچ `libwg.so`/`libwg-go.so` وجود ندارد — یعنی WG در code100 هم داخل sing-box اجرا می‌شده، نه با GoBackend.
- **مقایسه‌ی رفتاری در سطح دِکس:** ۳۶ رشته‌ی لاگ مسیر WG (`wg-core:`/`wg pre`/`wg evidence`/`wg verdict`) و رشته‌های تنظیمات (`dnsGuard`, `remoteDns`, `directDns`, `blockQuic`, `bypassLan`, verdictها) بین code100 و code101 **کاملاً یکسان**‌اند. دلتای رشته‌ای فقط policy/trade است.

**نتیجه:** رگرسیون اپ‌سوئی در مسیر WG بین code100 و code101 وجود ندارد؛ session موفق code100 به سرور 81.28.254.71 وصل می‌شد (گزارش code100) و session ناموفقِ لاگ، تونل دیگری بود (s107dl… → 81.28.254.107) که سرورش initiation جلسه را بی‌جواب گذاشت در حالی که به probe پیش‌پرواز پاسخ داده بود.

## B. ریشه‌یابی WG

1. سرور peer (‎.107) بعد از پاسخ به probe، initiation جلسه‌ی اصلی را نادیده گرفت — الگوی سروری که peer را به اولین initiator پین می‌کند یا registration حساب مشکل دارد. سمت اپ، خروجی کانفیگ با باینری رسمی sing-box v1.14.4 اجرا و تأیید شد ( handshake بلافاصله شلیک می‌شود؛ روتینگ سالم).
2. کوری‌لاگ WG هرگز نوشته نمی‌شد (فقط مسیر Xray) → مکانیزم evidence نابینا و پیام «bind never started» غلط — در v102 فیکس شد.
3. probe پیش‌پرواز قبل از هر session شلیک می‌شد → در v102 فقط روی تلاش دوم به بعد رفت (تلاش اول مثل اپ رسمی خالص).
4. کانفیگ بدون `route.default_domain_resolver` که در کور واقعی 1.14.4 FATAL است — در v102 اضافه شد (+MTU clamp، حذف rule تکراری، ۶ تست).

## C. بازیابی/اصلاح WG

چون معماری و رفتار code100 عیناً حفظ شده بود، «بازیابی» = رسیدن به parity کامل با رفتار verified era (همان که code100 انجام می‌داد) — انجام‌شده در v102 و حفظ‌شده در v103: coreLogFile، effectiveMtu(1420)، precheck فقط روی retry، default_domain_resolver، هیکل endpoint سازگار با 1.14.4. UI و دیتای کاربر دست‌نخورده؛ هیچ downgrade یا تغییر معماری انجام نشد.

## D. تحلیل لاگ OpenVPN (ترتیب زمانی)

1. **precheck:** مختصات همان profile.host:port:proto است (OpenVpnEngine.remotePrecheck) و هم‌مختصات با موتور ✓. پاسخ «(16B, opcode 8)» = P_CONTROL_HARD_RESET_SERVER_V2 — سرور زنده است و در سطح پروتکل به hard-reset پاسخ می‌دهد.
2. **TLS:** VERIFY OK depth=1/0 → کنترل‌چنل و مسیر CA سالم؛ مواد TLS (ca/cert/key/tls-crypt/tls-auth/key-direction/remote-cert-tls/verify-x509-name) در compat و سفید‌لیست ovpn3-minimal حفظ می‌شوند (audit خط‌به‌خط + تست).
3. **TCP EOF بعد از پروازِ TLS کلاینت** (in:3444/out:1024): سرور بعد از دریافت flight کلاینت اتصال را می‌بندد. هیچ نقص سمت کلاینت در کد یافت نشد — الگو با «نیاز سرور به user-pass/کلاینت‌سرتیفیکیت» یا «قطع DPI در میانه‌ی هندشیک» سازگار است (توصیه‌ی پایدار: tls-crypt از پرووایدر).
4. **UDP:2500:** سکوت کامل تا KEEPALIVE_TIMEOUT — همان سرور روی UDP پاسخ نمی‌دهد؛ سوئیچ بین پورت‌ها رفتار خود کانفیگ چند-remote است، نه تغییر اپ.
5. **زندگی‌سرویس:** ریس آغازین واقعی پیدا شد (بند E) — و اصلاح شد. زامبی‌گارد حذف نشد؛ state-aware شد.

## E. ریشه‌یابی OpenVPN (سمت اپ)

**ریس DISCONNECTED آغازین:** کتابخانه در هر START، وضعیت اولیه‌ی `updateState(): DISCONNECTED` را broadcast می‌کند؛ poller (تایک ۱ ثانیه) آن را می‌بیند و اگر موتور قبلاً به PREPARING/CONNECTING رفته باشد، شاخه‌ی «session ended» اجرا و zombie guard سرویس را می‌کشد — جلسه‌ای که هنوز شانس شروع نداشته. فیکس v103: **gate فعالیت core** — DISCONNECTED فقط وقتی می‌تواند جلسه را تمام کند که در این session فعالیت core واقعی (CONNECTING/READYFORCONNECT/CONNECTED) دیده شده باشد. پاکسازی‌های قانونی حفظ شده‌اند (drop وسط جلسه، TRANSPORT_ERROR، استاپ کاربر همه مثل قبل کار می‌کنند).

## F. فایل‌های تغییرکرده (این مرحله)

- `app/src/main/kotlin/io/otared/vpn/engine/OpenVpnEngine.kt` — core-activity gate + فیلد و reset جلسه‌ای.
- `core/src/main/kotlin/io/otared/core/parser/Ovpn3Minimal.kt` — افزودن tls-version-min / remote-random / static-challenge به سفید‌لیست (هر سه توسط کلاینت رسمی OpenVPN3 تولید می‌شوند → eval_config-safe).
- `core/src/test/kotlin/io/otared/core/parser/Ovpn3MinimalV103Test.kt` — ۵ تست تضمین حفظ مواد TLS، انتقال verbatim دایرکتیوهای v103، ترتیب remotes، حضور تضمین‌های full-tunnel و حذف درست junk های 2.x.
- `app/build.gradle.kts` — versionCode 103.

(فیکس‌های v102 حفظ شدند: WireGuardEngine، SingBoxConfigBuilder، OtaredVpnService، ProtocolConfigGenTest، WgConfigV102Test.)

## G. نتیجه‌ی بیلد

- `:core:test` → **۲۶۶ تست، صفر شکست** (۱ skip از قبل موجود).
- `:app:assembleRelease` → **BUILD SUCCESSFUL**؛ APK: `versionCode=103`، نشانگرهای v103 در دِکس تأیید شد (`startup-race guard`، `tls-version-min`، `remote-random`، `static-challenge`).

## H. نتایج تست عملکردی

**انجام‌شده (با شواهد):** پارس و بیلد کانفیگ WG و تطبیق با کور واقعی 1.14.4 (check + runtime: handshake شلیک شد)؛ حفظ کامل مواد TLS و دایرکتیوها در ovpn3-minimal (تست)؛ معتبربودن کانفیگ پس از default_domain_resolver؛ parity دِکس WG با code100؛ چرخه‌ی حالت OpenVPN با gate جدید در سطح منطق/تست واحد.
**قابل‌انجام نبود:** هندشیک واقعی WG/OpenVPN به سرورهای provider از sandbox (سرور .107 از اینجا فقط از راه تست کورِ لینوکس با کلید جعلی probe شد؛ اتصال واقعی نیازمند شبکه/کلیدهای کاربر است) و تست UI روی دستگاه. این‌ها باید با نصب code103 و «هم‌رسانی گزارش» تأیید شوند.

## I. رگرسیون

UI/Compose، تم، رنگ، آیکون، ناوبری و برندینگ: **بدون هیچ تغییر** (فقط کد engine/core). VLESS/Hysteria/Xray/sing-box: مسیر پروفایل و بیلدر دست‌نخورده؛ تنها تغییرات مشترک بیلدر = default_domain_resolver (لازمِ کور 1.14.4، تست‌شده با check رسمی) و حذف rule تکراری — هر دو با ۶ تست v102 قفل شده‌اند. دیتا/کلیدها/گواهی‌ها دست‌نخورده؛ هیچ creds هاردکد نشده؛ TLS/امضای سرتیفیکیت غیرفعال نشده.

## J. مسائل باقی‌مانده (صادقانه)

1. قطع mid-handshake سرور OpenVPN (TCP EOF بعد از VERIFY OK) سمت سرور/مسیر است — کلاینت نمی‌تواند سروری را که قطع می‌کند مجبور به پاسخ کند؛ با tls-crypt از پرووایدر یا creds معتبر قابل‌رفع است (پیام خطای دقیق‌شده همین را می‌گوید).
2. بی‌پاسخی سرور WG روی peer ‎.107 به session initiator — با لاگ code102/103 (کوریلاگ اکنون نوشته می‌شود) قطعی می‌شود؛ اگر تکرار شد، پرووایدر.
3. کرش `beginBroadcast` داخل AAR tim06 ریشه‌یابی کامل نمی‌شود (سورس AAR در دسترس نیست) — debounce در v102 شانس رِیس را کم کرد؛ رفع قطعی نیازمند پچ کتابخانه است.
4. کانفیگ‌های AmneziaWG در کور 1.14.4 پشتیبانی نمی‌شوند (خطای صادقانه هنگام import — از قبل by-design).

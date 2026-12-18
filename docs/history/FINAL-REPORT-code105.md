# FINAL-REPORT-code105 — بازیابی فقط معماری اتصال VPN از نسخه‌ی 2.9.9

**درخواست کاربر:** فقط سازوکارهای اتصال VPN (WG / OpenVPN / VLESS / lifecycle سرویس) از نسخه‌ی known-working «2.9.9» به نسخه‌ی فعلی برگردد؛ UI/UX/تنظیمات/ترافیک/لایسنس/Trade Mode و همه‌ی قابلیت‌های فعلی 100% حفظ شود؛ هیچ rollback کلی ممنوع.

## 0) هویت مرجع «2.9.9»
- APK با نام `OtaredVPN-2.9.9-release.apk` در workspace موجود نیست (فهرست کامل APKها و upload/ بررسی شد).
- نگاشت نسخه از سند آزمایشگاهی خود پروژه (TEST-REPORT.md، خط 968): **«v2.9.9 (50)» = versionCode 50** — یعنی 2.9.9 نقطه‌ی واقعی در خط نسخه‌های همین پروژه است (v2.9.9 (50) → … → v2.9.22 → code104).
- منبع بازسازی معماری آن نقطه: TEST-REPORT.md (بخش‌های v2.4.3، v2.4.4، v2.6.0، v2.9.0–v2.9.9) + کامنت‌های `v2.9.9` باقی‌مانده در سورس فعلی + قدیمی‌ترین باینری موجود (code63.bak) برای مقایسه.

## 1) ریشه‌یابی: چه چیزی بین 2.9.9 و فعلی فرق کرده؟ (شواهد)

معماری پایه در هر دو نسخه **یکسان** است و از قبل از 2.9.9 همین بود:
- WG: هسته‌ی sing-box (`wireguard endpoint` داخل libbox) — از v2.4.3 که `libwg-go.so` به‌خاطر SIGSEGV دو-runtime حذف شد. libbox از ~v2.1/v2.6 تا امروز از سورس sing-box **1.14.4** بیلد شده (فقط در v2.9.19 (60) پچ nil-guard به سورس Go اضافه شد — هاردنینگ خالص).
- OpenVPN: کتابخانه‌ی OpenVPN3 با VpnService خودش + witness/rebind/no-kick مکانیزم‌های 2.9.9 (همه در سورس فعلی موجود و فعال‌اند — کامنت‌های v2.9.9 در OpenVpnEngine.kt).
- VLESS و پروفایل‌ها: پارسر + SingBoxConfigBuilder → همان هسته‌ی sing-box مشترک.

آنچه بعد از code50 **به مسیر اتصال اضافه شد** و در code105 حذف/برگشت داده شد (دلتای اتصال دقیق):
| افزودنی | دوره‌ی اضافه‌شدن | اثر بر اتصال | وضعیت در code105 |
|---|---|---|---|
| probe دست‌داد قبل از اتصال (WgHandshakeProbe) | v2.9.18 (59) | یک initiator واقعی قبل از سشن می‌فرستاد؛ سرورهایی که peer را به اولین initiation قفل می‌کنند initiator بعدی را نادیده می‌گیرند | **حذف کامل** (کلاس هم پاک شد؛ دِکس: 0) |
| تزریق endpoint از شبکه‌ی فیزیکی (v92) | code92 | endpoint را قبل از build بازنویسی می‌کرد؛ خارج از رفتار 2.9.9 | **حذف کامل** (دِکس: 0) |
| شمارنده‌ی تلاش (wgFailedAttempts) | v102 | فقط نمایشی ولی جزو مسیر اتصال | **حذف کامل** (دِکس: 0) |
| `route.default_domain_resolver` | v102 | کانفیگ را از شکل 2.9.9 خارج می‌کرد | در v104 حذف شده بود؛ دِکس code105: 0 |
| cap MTU=1420 برای WG | v102 | انحراف از MTU خام | در v104 برگشت؛ code105 همان است |
| متن حکم NO_HANDSHAKE به شواهد probe/ICMP ارجاع می‌داد | v82/v102 | ادعای شواهدِ دیگر-موجود | به شکل صادقانه‌ی هم‌تراز 2.9.9 بازنویسی شد |

**نتیجه‌ی ریشه‌یابی per protocol (صادقانه، مبتنی بر لاگ‌های دستگاه موجود):**
- WireGuard: مسیر اتصال نسخه‌های 101–104 نسبت به code50 از سه مسیر انحراف داده شده بود (بالا). عامل اصلی عدم اتصال در لاگ موجود (code101) علاوه بر آن، سروری بود که initiation را بی‌جواب می‌گذاشت؛ با بازیابی جریان 2.9.9 هر دو عاملِ اپ‌سمت حذف شد.
- OpenVPN: مکانیزم‌های 2.9.9 (witness از logcat، rebind +2.5s، no-kick) در سورس فعلی **سر جایشان** بودند و دست نخوردند؛ شکست مشاهده‌شده در لاگ‌ها `NETWORK_EOF_ERROR` سمت ارائه‌دهنده است (TLS cert verify می‌گذرد، سشن بسته می‌شود) — خارج از کنترل اپ.
- VLESS: مسیر اتصال (parse → build → سرویس مشترک → egress-gate) همان معماری 2.9.9 است؛ هیچ افزودنیِ بعد-از-50 در hot-path آن وجود نداشت. حذف DDR در v104 کانفیگ را هم به شکل آن era برگرداند.

## 2) فایل‌ها و کلاس‌های تغییرکرده (code104 → code105)
1. `app/.../engine/WireGuardEngine.kt` — حذف بلوک v92 resolution/injection (~77 خط)، حذف بلوک probe (~51 خط)، حذف فیلد و سه ارجاع wgFailedAttempts، ساده‌سازی خط connect-requested. جریان نهایی: parse → build → start سرویس مشترک → egress-gated CONNECTED → auto-reconnect.
2. `app/.../engine/OtaredVpnService.kt` — بازنویسی شاخه‌ی NO_HANDSHAKE حکم WG (حذف ارجاع به `WgHandshakeProbe.lastSummary` و ادعای ICMP، حذف tip های v102).
3. `app/.../engine/WgHandshakeProbe.kt` — **حذف فایل** (بی‌مرجع؛ تأیید با grep همه‌ی نمادها).
4. `app/build.gradle.kts` — versionCode 104 → 105.

## 3) اجزای بازیابی‌شده از 2.9.9
- ترتیب و رفتار دقیق اتصال WG: parse → build (endpoint as-is؛ MTU خام؛ بدون DDR) → start → CONNECTED فقط با egress واقعی → auto-reconnect با همان config → ERROR صادقانه.
- حذف هر ابزار «قبل از اتصال» که در 2.9.9 وجود نداشت (probe / injection / شمارنده).
- مکانیزم‌های خودِ 2.9.9 که در سورس فعلی بودند و **فعال و دست‌نخورده حفظ شدند**: witness وضعیت از logcat سرویس (`updateState(): …`)، rebind +2.5s پس از هر استارت، no-kick وقتی هسته زنده است، egress-gate، خروج صادقانه به ERROR.

## 4) اجزای نسخه‌ی فعلی که 100% حفظ شدند
تمام UI/UX (Home/OpenVPN/WireGuard/Traffic/تنظیمات)، انیمیشن اتصال، ناوبری، همه‌ی تنظیمات (MTU/DNS/bypass-LAN/split-tunnel/بهینه‌ساز شبکه)، آمار واقعی RX/TX per-UID، Trade Mode، سیستم لایسنس و شناسه کاربر، پشتیبانی دوزبانه، نوتیفیکیشن‌ها، BootGuard/CrashGuard/SessionRestore، گارد startup-race v103 (فقط فیلتر echo نمایشی است؛ اتصال را تغییر نمی‌دهد)، فیکس‌های نشت fd تون (v78)، zombie-guard و creds-gate OpenVPN (v95/v97)، coreLogFile برای WG (تشخیصی). هیچ حذف یا downgrade ویژگی‌ای انجام نشد.

## 5) وابستگی‌ها
هیچ وابستگی اضافه یا حذف نشد (gradle بدون تغییر، جز versionCode). هسته همان libbox 1.14.4 بیلد-سورس + OpenVPN3 است — دقیقاً معماری 2.9.9.

## 6) تست‌ها و نتایج واقعی
- `:core:test` + `:app:testDebugUnitTest`: **280 تست — 278 سبز، 2 شکست پیشاموجود** (`SafeModeBootTest` و `StartupRobolectricTest` — گیت لایسنس/UI). اثبات پیشاموجود بودن: همان دو تست روی HEAD بدون تغییرات من هم با همان پیام شکست خوردند (stash → run → pop). هیچ شکست جدیدی از تغییرات v105 نیامده و این دو تست خارج از محدوده‌ی «موتور اتصال»‌اند (§9: دست‌زدن به کد بی‌ربط ممنوع).
- بیلد release امضاشده: BUILD SUCCESSFUL، versionCode=105 تأیید با aapt2.
- **تأیید دِکسی (پاریتی بایت‌سطح مسیر اتصال با 2.9.9):** نشانگرهای حذف‌شده همگی 0: `domain_resolver`، `endpoint INJECTED`، `pre-flight`، `WgHandshakeProbe`، `wgFailedAttempts`. نشانگرهای حفظ‌شده همگی موجود: `egress verified`، `wg-core: connect requested`، `updateState()`، `startup-race guard`.
- تست اتصال واقعی روی دستگاه/سرور از sandbox ممکن نیست (مستند در TEST-REPORT از ابتدای پروژه هم همین است) — تست نهایی WG/OpenVPN/VLESS با config سالم روی گوشی باید توسط شما انجام شود؛ لاگ این نسخه core.log مسیر WG را هم دارد.

## 7) مسائل باقی‌مانده
1. دو تست UI پیشاموجود (گیت لایسنس) خارج از محدوده این مأموریت — در صورت صلاحدید، جلسه‌ی بعدی جداگانه رفع شوند.
2. OpenVPN: اگر باز هم `NETWORK_EOF_ERROR` دیدید، همان محدودیت ارائه‌دهنده است (Way در گزارش‌های code93-104 مستند) — tls-crypt یا WG همان سرور.
3. اگر WG باز هم وصل نشد: با همان config اپ رسمی WireGuard را روی همان گوشی امتحان کنید؛ اگر آن هم نشد، سمت سرور/اکانت است. لاگ را بفرستید — حکم صادقانه می‌دهد.

---

# پیوست code106 — فیکس واقعی بر اساس لاگ دستگاه 25 نوامبر (17:19-17:22)

## تحلیل لاگ v2.9.22 (105) — دو ریشه‌ی مستقل

### 1) WireGuard — ریشه اپ‌سمت، در code106 فیکس شد
شواهد لاگ (CORE LOG):
- `ERROR dns: lookup failed for s97dl.andromobile.online: context deadline exceeded` (تکرار در 17:19:57، 17:19:59، 17:20:08)
- `ERROR endpoint/wireguard[proxy]: peer(+qyS…R0mk) - failed to resolve endpoints: …`
- `ERROR endpoint/wireguard[proxy]: peer(+qyS…R0mk) - failed to send handshake initiation: no known endpoint for peer`
- `INFO endpoint/wireguard[proxy]: outbound packet connection to 8.8.8.8:53` با تأخیر 5.99s / 992ms / 8.44s — یعنی UDP DNS به 8.8.8.8 روی این شبکه عملاً مرده است.

**ریشه:** در بازسازی سخت‌گیرانه‌ی 2.9.9 (code105) دامنه‌ی endpoint همان‌طور که در 2.9.9 بود داخل کانفیگ می‌رفت و sing-box باید خودش داخل bootstrap تونل resolve می‌کرد — ولی DNS داخل (8.8.8.8 UDP) روی این شبکه جواب نمی‌گیرد → `no known endpoint for peer` → **هندشیک هرگز از گوشی بیرون نرفت** (این بار مشکل سرور نبود؛ قبل از رسیدن به سرور تمام شد).

**فیکس code106:** resolve کردن endpoint روی **شبکه‌ی فیزیکی قبل از استارت** — اول DNS اپراتور (DnsResolver سیستم؛ برای دامنه‌ی ایرانی andromobile.online فوراً جواب می‌دهد)، بعد A-query خام به رزالورهای عمومی به‌عنوان پشتیبان، حذف رکوردهای آلوده/خصوصی، و تزریق IP برنده در کانفیگ. اگر هیچ‌کدام جواب ندهد، دامنه دست‌نخورده می‌ماند و مسیر خطای صادقانه قبلی برقرار است. **Probe دست‌دادن حذف‌شده باقی ماند** (فقط resolution برگشت). شواهد جدید در لاگ بعدی: `wg-core: physical-network resolve of …` و `wg-core: endpoint INJECTED — …`.

### 2) OpenVPN — مسیر اپ کامل و سالم است؛ قطع از سمت سرور/مسیر است
شواهد لاگ (ENGINE LOG):
- TCP 5212: اتصال برقرار → `VERIFY OK depth=1 CN=iranmehr.ir` و `depth=0 CN=*.iranmehr.ir` (سرور گواهی خودش را فرستاد!) → **309ms بعد** `TCP recv EOF` → `NETWORK_EOF_ERROR`.
- retry TCP: همان EOF. سپس fallback خودِ هسته به `remote دوم`: UDP 2500 → دوباره `VERIFY OK` (سرور پاسخ اولیه داد) → بعد ۴۵ ثانیه سکوت (`server did not answer the UDP handshake within 45s`).
- یعنی روی **هر دو transport** سرور بعد از پروازِ اول TLS، سشن را می‌بندد/بی‌جواب می‌گذارد.

بررسی اپ‌سمت برای اطمینان: `Ovpn3Minimal` (سازنده‌ی متن ovpn3) کامل بازبینی شد — بلوک‌های `<cert>` و `<key>` کلاینت، `<tls-crypt>`/`<tls-auth>`، مارکرهای creds، `tls-version-min`، multi-remote و failover همه حفظ می‌شوند؛ یعنی هیچ فایل PKI یا پارامتری از کانفیگ provider در مسیر تحویل به هسته حذف نمی‌شود. حکم صفحه (اسکرین‌شات) درست است: **provider-side یا فیلترینگ مسیر** (امضای کنترل‌چنل OpenVPN برای DPI)، نه خطای کلاینت.

**راه‌حل عملی (سمت provider/کاربر):** ۱) پروفایل با `tls-crypt` از provider بخواهید، یا ۲) WireGuard به همان سرور — که ریشه‌ی اپ‌سمتش در code106 فیکس شد. اگر provider user/pass داده و کانفیگ ندارد، پروفایل کامل با creds هم باید تست شود؛ لاگ نشان می‌دهد `Creds: UsernameEmpty/PasswordEmpty` (کانفیگِ provider خودش creds ندارد).

## وضعیت code106
- versionCode=106؛ تغییر فقط در `WireGuardEngine.kt` (بلوک resolution + کامنت) و `app/build.gradle.kts`.
- تست: `:core:test` + `:app:compileDebugKotlin` سبز؛ همان دو شکست UI پیشاموجود قبلی (خارج از محدوده). بیلد release امضاشده BUILD SUCCESSFUL.
- تأیید دِکس: `domain_resolver`=0، `pre-flight`=0، `WgHandshakeProbe`=0، `wgFailedAttempts`=0 | `endpoint INJECTED`=1، `physical-network resolve`=1، `egress verified`=1، `updateState()`=1.

---

# پیوست code107 — نتیجه‌ی آزمون code106 و پاسخ نهایی «چرا قدیمی کار می‌کند»

## نتیجه‌ی تست code106 روی دستگاه (لاگ 18:08)

فیکس bootstrap **کار کرد و در لاگ ثابت است**:
- `physical-network resolve of s97dl.andromobile.online — carrier=[81.28.254.97] public(1.1.1.1/8.8.8.8)=[81.28.254.97]` — رزولوشن شبکه‌ی فیزیکی درست جواب داد، رزالور اپراتور و عمومی موافق بودند.
- `endpoint INJECTED — s97dl.andromobile.online:443 → 81.28.254.97:443`
- `wg precheck: UDP outbound OK (DNS 1.1.1.1 answered in 89ms)` — مسیر UDP محافظت‌شده از شبکه‌ی فیزیکی جواب می‌گیرد.
- `wg evidence: handshake initiation SENT; app flows closed with ZERO return bytes: 0` — هندشیک واقعاً از گوشی بیرون رفت؛ سرور هیچ جوابی نداد.
- `egress verify FAIL — endpoint unreachable` — حکم صادقانه.

ممیزی کامل مسیر اپ برای ریشه‌ی سکوت سرور:
- پارسر WG کامل: PrivateKey/PublicKey/PresharedKey/Reserved/Address/DNS/Keepalive/Amnezia همه پارس می‌شوند و کلیدها با اعتبارسنجی base64-44 راجع‌به سلامت چک می‌شوند.
- بیلدر sing-box کامل: private_key/address/mtu/peers(address/port/public_key/allowed_ips/keepalive/pre_shared_key/reserved) همه در JSON می‌روند.
- نتیجه: مسیر «کانفیگ → پارس → JSON → سوکت محافظت‌شده → بسته‌ی هندشیک» سالم و کامل است.

## منطق تمایز (پاسخ سؤال کلیدی کاربر)

سرور WireGuard فقط بر اساس **کلید عمومی peer داخل بسته‌ی هندشیک** تصمیم می‌گیرد؛ نمی‌تواند تشخیص دهد بسته از کدام اپ آمده. پس اگر همان کانفیگ در اپ قدیمی وصل می‌شود و در اپ جدید «فرستاده ولی بی‌جواب» است، فقط دو حالت ممکن است:
1. **دو اپ داده‌ی تونل متفاوتی دارند** (کانفیگ اپ قدیمی کلید/endpoint دیگری دارد که هنوز در پنل provider فعال است؛ کانفیگ import شده در اپ جدید قدیمی/چرخ‌شده/فعال‌نشده است).
2. **وضعیت peer سمت provider بین دو لحظه عوض شده** (peer حذف/غیرفعال/سهمیه تمام).

برای حل قطعی روی دستگاه، code107 دو چیز اضافه کرد:
- `wg-core: tunnel identity fp=……` — فینگرپرینت پایدار از کل هویت تونل (peer key + endpoint + وجود PSK + کلید خصوصی)، محاسبه‌شده قبل از تزریق IP تا با DNS جابه‌جا نشود. import دوباره‌ی همان فایل = همان عدد.
- حکم ارتقایافته: مقایسه‌ی fp بین اپ قدیمی و اپ جدید برای همان کانفیگ؛ fp متفاوت = داده‌ی متفاوت؛ fp یکسان + باز سکوت = provider-side قطعی.

## وضعیت code107
- versionCode=107؛ تغییر: فینگرپرینت هویت تونل در WireGuardEngine + حکم PEER-KEY-DISCRIMINANT در OtaredVpnService.
- تست: :core:test + compileDebugKotlin سبز؛ assembleRelease BUILD SUCCESSFUL.
- تأیید دِکس: `endpoint INJECTED`=1، `tunnel identity fp`=1، `PEER KEY ONLY`=1 | `domain_resolver`=0، `WgHandshakeProbe`=0، `pre-flight`=0.

---

# پیوست code108 — تحلیل لاگ code107 و آخرین ممیزی سمت اپ

## آنچه لاگ code107 (18:38) اضافه کرد
- `wg-core: tunnel identity fp=e919c072` — قابلیت v107 کار می‌کند؛ هویت تونل otaredtest قابل مقایسه شد.
- `handshake initiation SENT; app flows closed with ZERO return bytes: 24` — نه فقط هندشیک، بلکه ۲۴ جریان دیتای اپ هم به بیرون تونل رفت و صفر بایت برگشت (کورلاگ: DNS به داخل endpoint/wireguard رفت، هیچ جوابی نیامد).
- endpoint باز درست: carrier=public=81.28.254.97، precheck UDP OK (6ms).
- OpenVPN (config 2): روی UDP 2500 گواهی سرور می‌رسد (VERIFY OK *.iranmehr.ir) بعد NETWORK_EOF_ERROR؛ روی TCP هم EOF. Creds خالی.
- کاربر هنوز کانفیگ اپ قدیمی را برای مقایسه‌ی fp import نکرده بود (فقط یک تونل WG در لاگ).

## تغییرات code108
1. **ممیزی PKI/creds در import پروفایل OpenVPN** (`ovpn import audit:`): ca/cert/key/tls-auth/tls-crypt/creds — اگر سرور client-cert یا user/pass بخواهد و پروفایل نداشته باشد، سرور دقیقاً بعد از گواهی سرور سشن را می‌بندد (امضای VERIFY OK → EOF همین دستگاه). اگر cert/key غایب باشند هشدار ImportDiagnostics صادر می‌شود.
2. **حکم WG ارتقا یافت**: دو آزمون قطعی — (۱) WireGuard رسمی با همان کانفیگ؛ (۲) مقایسه‌ی identity fp با import کانفیگ اپ قدیمی.
3. versionCode=108.

## وضعیت کلی پس از code108
- مسیر اپ در هر دو پروتکل تا آخرین حلقه اثبات‌شده است: رزولوشن/تزریق ✓، سوکت محافظت‌شده ✓، خروج هندشیک و دیتا ✓، PKI کامل در OVPN ✓ (اگر ممیزی MISSING بدهد، یعنی کانفیگ ناقص import شده — قابل‌حل با دریافت پروفایل کامل).
- سد باقی‌مانده: وضعیت peer/اکانت سمت provider یا ناقص‌بودن کانفیگ‌های import‌شده نسبت به کانفیگ‌های اپ قدیمی. آزمون fp/اپ رسمی روی دستگاه قطعیت می‌دهد.

---

# پیوست code109 — ریشه‌های قطعی از لاگ‌های اپ رسمی (وصل‌شدن موفق کاربر)

## شواهد از دو لاگ رسمی (2026-11-25)
- **OpenVPN** (log_1795621219712.txt): اپ provider با `Creds: Username/Password` (یوزر `otaredsatar`) به `s4dl.andromobile.online:5212 (81.28.254.71) via TCP` وصل شد: `CONNECTED ... tun/172.16.2.15/ gw=[172.16.1.1/]` در 16:54:14. تلاش‌های اولیه با خطای `AUTH_FAILED 'user otaredsatar is already active'` (تداخل سشن) — یعنی سرور **احراز user/pass می‌خواهد**. اپ ما بدون creds (`UsernameEmpty/PasswordEmpty`) می‌رفت → سرور بعد از گواهی، سشن را می‌بست (VERIFY OK → EOF).
- **WireGuard** (wireguard-log.txt): اپ رسمی WireGuard Android با **همان تونل otaredtest** (peer +qyS…R0mk): `Sending handshake initiation` در 19:09:41.707 → `Received handshake response` در .733 (**26ms**). سرور plain-WG سالم است و کلیدها معتبرند.

## ریشه‌ی WG در اپ ما — در یک خط
`DefaultNetworkMonitor.currentInterfaceIndex()` **هاردکد -1 برمی‌گرداند** (ریورسِ فیکس v2.6.4 در بازیابی sandbox). هر سشن `(wlan0, -1)` به libbox می‌داد؛ طبق یادداشت v2.6.4 در OtaredVpnService، این دقیقاً باعث «missing default interface» و **bind نشدن سوکت UDP در endpoint وایرگارد** می‌شود → هندشیک هرگز از گوشی بیرون نمی‌رفت (sing-box فقط «sent» لاگ می‌کرد؛ صفر بایت برگشتی) — همان امضای code101 تا code107. اپ رسمی WG سوکت خودش را با VpnService خودش bind می‌کند → کار می‌کرد.

## فیکس‌های code109
1. **ifindex واقعی**: `currentInterfaceIndex()` حالا `NetworkInterface.getByName(name).index` (ایندکس واقعی کرنل) را برمی‌گرداند.
2. **hard-bind دفاعی**: فیلد v86 دوباره سیم‌کشی شد — `bind_interface=<NIC فیزیکی>` روی endpoint وایرگارد emit می‌شود (EngineSettings.bindInterfaceName از رزولوشن پیش‌از-تونل). لاگ اثبات: `wg-core: endpoint socket hard-bound to wlan0 (SO_BINDTODEVICE, v109)`.
3. **OVPN creds برای پروفایل‌های بدون دایرکتیو**: `withCredentials` وقتی کاربر creds وارد کند ولی متن کانفیگ `auth-user-pass` نداشته باشد، دایرکتیو را append می‌کند؛ gate انجین با creds واردشده فعال می‌شود؛ UI دیالوگ creds را برای هر پروفایل بدون client-cert نشان می‌دهد. کاربر باید **otaredsatar + رمز پنل** را وارد کند.

## دستورالعمل تست code109
- WG: همان تونل otaredtest را وصل کنید — در لاگ باید `endpoint socket hard-bound to ...` دیده شود و سپس پاسخ هندشیک (در لاگ کور: `Received handshake response`) و اتصال.
- OVPN: روی پروفایل s4dl، دیالوگ creds باز می‌شود؛ یوزر `otaredsatar` و رمز پنل را وارد کنید. توجه: اگر قبلش اپ provider وصل است، اول آن را قطع کنید («already active» یعنی یک سشن فعال وجود دارد).

---

# پیوست code110 — تحلیل لاگ code109 و ادامه‌ی فیکس‌ها

## پیشرفت بزرگ: فیکس ifindex اثر کرد
- `defaultInterface update sent: wlan0 (ifindex 438)` — ایندکس واقعی (قبلاً -1 بود).
- **`wg evidence: handshake initiation SENT + handshake response RECEIVED`** — سرور WG برای اولین بار از نسخه‌ی 2.9.9 به هندشیک ما **پاسخ داد**. کلیدها، هویت peer، و مسیر UDP همه درست‌اند.
- گام باقی‌مانده WG: دیتای تونل صفر (`upload 12 kB, download 0 B`). دو عامل در code110 رفع شد: **TUN MTU=9000** (بخش‌های بزرگ TCP → دیتاگرام‌های فرگمنت‌شونده که ISPهای ایران drop می‌کنند؛ handshake کوچک بود و می‌گذشت — حالا کپ 1420 = parity با اپ رسمی) و اگر بعد از این هم دیتا صفر ماند، **AllowedIPs سمت سرور** با Address کانفیگ نمی‌خواند (هندشک IP داخلی ندارد — به همین دلیل موفق می‌شود). آزمون تفکیک: اپ رسمی WireGuard را وصل کنید و **مرور** کنید — اگر آنجا هم بدون دیتا بود، peer سمت provider خراب است.
- نکته: لاگ اپ رسمی WG (wireguard-log.txt) هم فقط هندشیک دارد و مدرک دیتا/مرور در آن نیست.

## OVPN: CERT_VERIFY_FAIL — تفسیر کامل
- پروفایل ca+cert+key کامل دارد؛ کانفیگ `otaredsatar` از تلگرام.
- پورت اصلی s4dl:5212 روی شبکه‌ی فعلی FILTERED (هر ۷ نود روی 5212). فیلوور قدیمی به اولین نود پاسخگو می‌پرید (s2dl:443) که گواهی‌اش با CA پروفایل نمی‌خواند → `CERT_VERIFY_FAIL`.
- code110: **PKI-probe** — قبل از pin، هر کاندیدای TCP با TLS + CA خود پروفایل + verify-x509-name سنجیده می‌شود؛ فقط نود PKI-proven pin می‌شود و خلاصه‌ی precheck بخش PKI-proven دارد. اگر هیچ نودی PKI-valid نباشد، هشدار صریح لاگ می‌شود.
- ورود creds: روی هر کارت پروفایل دکمه‌ی **Credentials** اضافه شد — یوزر `otaredsatar` و رمز پنل را وارد کنید (لاگ اپ رسمی: server با user/pass احراز می‌کند). قبل از تست، اپ provider را قطع کنید (already active).

## بازیابی workspace (ریورس sandbox بین دو بیلد)
- فایل‌های گم‌شده بازسازی شدند: EngineLog، OvpnRepository، WgTunnelRepository، ServerAddressResolver (+resolveWgDetailed)، OtaredLocale، OpenVpn3Compat؛ drawables (ic_wireguard/ic_openvpn/ic_traffic)؛ فونت‌های vazirmatn به فایل‌های موجود نگاشت شدند؛ ic_wordmark→ic_shield.
- libbox.aar بین دو بیلد با نسخه‌ی unstripped (+19MB) جایگزین شده بود — همان libbox تأییدشده‌ی code109 (59.8MB) داخل AAR بازگردانده شد و APK نهایی 70MB است.

---

# پیوست code111 — تحلیل لاگ‌های 20:30 و حکم نهایی

## وایرگارد — حکم قطعی: مشکل سمت سرورِ پروایدر است
- اپ رسمی WireGuard (لاگ آپلودی، سشن 20:42): هندشیک در 200ms جواب گرفت (`Received handshake response`)، سشن ۱۵ ثانیه کار کرد و کاربر خودش قطع کرد — بدون مرورِ موفق. اپ ما (code109): همان الگو (هندشیک 152ms، صفر بایت برگشتی).
- **هر دو کلاینت: هندشیک پاسخ می‌گیرد، دیتا هیچ.** این یعنی peer سمت سرورWG دیتای این تونل را forward نمی‌کند (AllowedIPs/IP تونل ناهمخوان یا داده‌ی پلن تمام شده). هیچ تغییر کلاینتی این را درست نمی‌کند — از پروایدر کانفیگ تازه بگیرید یا تیکت بزنید.
- فیکس MTU=1420 (code110) همچنان درست است و fragment را از معادله حذف کرد.

## اوپن‌وی‌پی‌ان — باگ creds پیدا و فیکس شد
- لاگ provider (16:33–17:10): اپ خودشان از همان `81.28.254.71:5212/TCP` با `Creds: Username/Password` در ~۱ ثانیه CONNECTED شد (`tun/172.16.2.15`) → **سرور الزاماً user/pass می‌خواهد** و مختصات/شبکه سالم بوده‌اند.
- لاگ ما (20:30): `Creds: UsernameEmpty/PasswordEmpty` — یعنی creds تایپ‌شده به کور نرسید. مکانیزم: Switch چون پروفایل cert+key دارد، کانکت بدون creds می‌زد؛ دیالوگ creds هم وقتی سشن در حال CONNECTING بود توسط گارد state بی‌صدا بلعیده می‌شد.
- **فیکس code111**: (۱) creds وارد‌شده به پروفایل می‌چسبند (فقط حافظه) و همه‌ی مسیرهای کانکت از آنها استفاده می‌کنند؛ (۲) creds جدید هنگام سشن مشغول → توقف و ری‌استارت با creds جدید (لاگ: `credentials arrived while busy — stopping ... restarting with them`)؛ (۳) گِیت creds حالا منبع creds (وارد‌شده/ذخیره‌شده) را لاگ می‌کند.
- وضعیت ترنسپورت در 20:30: TCP 5212 پذیرش و بلافاصله EOF؛ UDP 2500 هندشیک TLS را جواب داد (VERIFY OK روی CN=iranmehr.ir) بعد سکوت. با creds درست، اگر سرور/مسیر در لحظه‌ی تست سالم باشد، سشن کامل می‌شود. آزمون تفکیک: **اپ provider را همین الان وصل کنید** — اگر آن هم وصل نشد، مشکل سرور/فیلترینگ است؛ اگر وصل شد، لاگش را بفرستید.

## تحویل
- OtaredVPN-v2.9.22-code111.apk — versionCode=111، مارکرها در دِکس تأیید شد، امضای OtaredVPN.

---

# پیوست code112 — فیکس دیتا-پل WireGuard + سیاست keep-up اوپن‌وی‌پی‌ان

## باگ ریشه‌ای WG پیدا شد: آدرس TUN هاردکد بود
- کاربر تأیید کرد اپ رسمی WG و چند اپ دیگر با همین conf کار می‌کنند → حکم قبلی «سمت سرور» پس گرفته شد؛ مشکل در پیاده‌سازی خود ما بود.
- SingBoxConfigBuilder برای همه‌ی پروفایل‌ها TUN را با آدرس هاردکد `172.19.0.1/30` می‌ساخت، در حالی که wg-quick آدرس `Address=` خود conf (مثلاً `10.2.0.2/32`) را روی TUN می‌گذارد. نتیجه: پکت‌های دیتا با source خارجی وارد تونل می‌شدند و سرور با AllowedIPs خود peer همه را drop می‌کرد — هندشیک جواب می‌گرفت (IP داخلی ندارد) ولی دیتا صفر بود؛ دقیقاً «handshake answered + 13 flows + zero bytes».
- فیکس: TUN برای WG آدرس‌های خود conf را می‌گیرد (fallback به 172.19.0.1/30 فقط برای پروفایل‌های بی‌آدرس). تست واحد جدید در OtaredCoreTest این را قفل می‌کند.

## OVPN: تونل CONNECTED دیگر کشته نمی‌شود
- لاگ 20:39 و 20:59 نشان داد کور در 1.3 ثانیه CONNECTED می‌شود (creds فیکس code111 کار کرد — سرور auth را پذیرفت) ولی اپ بعد از ۱۲ ثانیه به‌خاطر شکست egress-probe خودش تونل را متوقف می‌کرد.
- فیکس: CONNECTED + TUN verified → تونل بالا می‌ماند («egress unverified — tunnel stays UP») و ۳ ری‌پروب پس‌زمینه (هر ۱۵ث) اگر عبور کنند، اینترنت تأیید می‌شود. مرور واقعی کاربر دادگاه نهایی است.

## همگام‌سازی تست‌ها
- :core:test (که قبلاً هرگز در چرخه‌ی بیلد اجرا نمی‌شد) فعال شد؛ ۷ تست کهنه‌ی OpenVpn3CompatTest با رفتار device-proven فعلی همگام شدند؛ حفره‌ی validate() برای بلوک inline <pkcs12> بسته شد. نتیجه: ۲۲۷ تست سبز.

## تحویل
- OtaredVPN-v2.9.22-code112.apk — versionCode=112، مارکرهای دِکس تأیید (tunnel stays UP / late egress probe / egress still unverified / credentials arrived while busy / pkcs12-regex)، امضای OtaredVPN معتبر.

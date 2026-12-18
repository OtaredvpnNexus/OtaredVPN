# FINAL-REPORT-code114 — Debug جامع موتور VPN، Performance، Stability و UX

**APK:** [OtaredVPN-v2.9.22-code114.apk](/home/z/my-project/download/OtaredVPN-v2.9.22-code114.apk) (arm64، versionCode=114، versionName=2.9.22، امضای همان keystore)
**پایه:** code113 (تگ گیت مبنا) — موتورهای سالم دست‌نخورده؛ فقط ریشه‌های اثبات‌شده اصلاح شدند.

---

## ۱) ریشه‌یابی خطاهای لاگ شما — هر یک با شواهد سورس

| خطای لاگ | ریشهٔ دقیق | اصلاح |
|---|---|---|
| `start inbound/tun[tun-in]: need one more IPv4 address in first prefix for system stack` | بیلدر در v112 آدرس TUN را از `Address=` پروفایل WG می‌گرفت؛ کانفیگ‌های WG آدرس را **/32** می‌دهند و sing-tun (استک system/mixed) برای گیت‌وی به یک آدرس دوم داخل همان پیشوند نیاز دارد. `/32` دقیقاً یک آدرس دارد → شروع TUN Abort می‌شود | `SingBoxConfigBuilder.normalizeTunPrefix()`: پیشوند IPv4 تنگ‌تر از /30 → /30 و IPv6 /128 → /126؛ **آدرس IP خودش دست نمی‌خورد** (منبع بسته‌های داخلی = همان قرارداد data-plane v112) و آدرس endpoint کانفیگ WG عیناً همان پروفایل می‌ماند. تست‌های core رفتار را قفل کردند |
| `ovpn-creds: open failed: EACCES (Permission denied)` | `OpenVpnConfParser.withCredentials` (core) فایل متنیِ plaintext creds می‌نوشت و بلافاصله `setWritable(false,false)` می‌گذاشت — **دومین connect** همان فایل را برای نوشتن باز می‌کرد → EACCES و افتادن بی‌سروصدای creds جلسهٔ دوم | فایل plaintext حذف شد (نقض قانون امنیتی هم بود): directive به `/dev/null` اشاره می‌کند؛ creds همچنان از مارکرهای base64 توسط OtaredCredsHook به core می‌رسند؛ فایل‌های legacy در پایان هر جلسه پاک می‌شوند. خطا «catch نشد» — مسیرش کلاً حذف شد |
| `protect fd=162 FAIL at dial time` | `autoDetectInterfaceControl` روی هر شکست protect همان لحظه `error()` می‌داد؛ در reconnect سریع/جابه‌جایی NIC، فریم‌ورک برای لحظه‌ای protect جلسهٔ باطل‌شده را رد می‌کند | زنجیرهٔ جدید: یک retry کوتاه (50ms) → اگر باز شکست، **bind به شبکهٔ فیزیکی** (Network.bindSocket — قوی‌تر از protect، حلقهٔ مسیریابی ناممکن) → فقط اگر هر دو رد شدند dial با صدای بلند fail می‌شود + readlink `/proc/self/fd` در لاگ برای تشخیص. هیچ شکستی silent نیست |
| `session-end witness \| profile=-` / `core event CONNECTING -> CONNECTING` | پایان جلسه idempotent نبود (اکوهای دیرهنگام witness را دوباره اجرا می‌کردند)؛ لاگ event نام state موتور را نشان نمی‌داد (core retry → READYFORCONNECT → CONNECTING دوباره، به‌شکل گیج‌کننده «CONNECTING -> CONNECTING») | `sessionSeq` + گارد `sessionEnded` (یک teardown per session)؛ witness حالا `session=N profile=M` می‌دهد؛ لاگ event حالا `(engine STATE)` دارد. گاردهای سالم v2.9.10/v94/v103 دست‌نخورده |
| `openTun: waiting for stale tun teardown` | رفتار طراحی‌شده و سالم (v2.5.4/v2.6.1): force-close فایل‌دیسکریپتورهای stale خودِ پروسه + انتظار bounded ≤1.6s + `establish()` که جلسهٔ قبلی را باطل می‌کند. لاگ «proceeding with stale tun present» فقط وقتی است که فریم‌ورک کند باشد — قطع کامل الگو لازم نبود | بدون تغییر پرخطر؛ lifecycle موجود (generation counter، force-close، انتظار bounded) حفظ شد |

## ۲) پاسخ به هر بند بریف (خلاصهٔ صادقانه)

- **۲ (TUN IPv4):** ریشه و فیکس بالا؛ WireGuard اکنون TUN را بدون این خطا initialize می‌کند. **VLESS/SS/سرور-پروفایل‌ها از قبل /30 بودند و تحت تأثیر نبودند.**
- **۳ (stale TUN/lifecycle):** سیستم موجود سالم بود + FIX-3 session identity. داوری تک-TUN از v113 هم فعال است.
- **۴ (protect/binding):** زنجیرهٔ retry→physical-bind→loud-fail بالا؛ bind_interface سخت WG (v109) و race DNS+HTTP egress (v76) دست‌نخورده.
- **۵ (OpenVPN failures):** CA/TLS/verify-x509 دست‌نخورده؛ AUTH_FAILED حالا از متن خود core تشخیص داده می‌شود و verdict واقعی به UI می‌رسد؛ creds هنگام connect قبل از هسته تزریق می‌شوند (v97 hook).
- **۶ (precheck delays):** فاز probe ها 7s→**4s**؛ dial خانواده/alt-ports با connect-timeout **1.5s** (نودهای FILTERED دیگر بودجه را نمی‌سوزانند)؛ وقتی نودِ خودِ پروفایل reachable اثبات شد، **کل sweep خانواده skip می‌شود**؛ DNS سیستم کش TTL-دار 120s (حذف lookup تکراری)؛ PKI موازی با بودجهٔ 4s. ورودی‌های معتبر (PKI-OK) همچنان تنها مجازِ pinning هستند — هیچ سروری «فقط چون پورتش باز است» انتخاب نمی‌شود.
- **۷ (state machine):** بند جدول بالا + نگاشت IDLE-as-retry سالم حفظ شد.
- **۸ (creds UX):** importِ پروفایل user/pass دار بلافاصله **دیالوگ اختصاصی creds** را باز می‌کند (فیلدهای زیر کارت v113 حذف شدند)؛ prefill از EncryptedStore؛ Show/Hide؛ Connect تا username خالی است غیرفعال؛ ذخیره در AndroidKeyStore AES-256-GCM؛ هیچ استخراجی از اپ‌های دیگر وجود ندارد/نخواهد داشت.
- **۹ (چک‌مارک):** حلقهٔ چرخان → **سبزِ تیک فقط وقتی core واقعاً CONNECTED** (احراز لزوماً گذشته) → قرمز روی AUTH_FAILED با متن خطا؛ چون core رویداد auth مستقل نمی‌دهد، برچسب «Authenticating…» صادقانه است — هیچ تیک فیک وجود ندارد.
- **۱۰ (single-session):** فقط روی شواهد صریح متن core («already connected/session limit/too many sessions/…») پیام انگلیسی دقیق نمایش داده می‌شود؛ timeout یا خطای عمومی هرگز به «دستگاه دیگر» تفسیر نمی‌شود.
- **۱۱ (WG):** بند ۲ ریشهٔ «stick in connecting» را می‌بندد؛ stage-timing (parse/resolve/build) هر connect ثبت می‌شود؛ هدف 3–5s با resolve موازی ≤3s + egress-gate مسابقه‌ای موجود قابل حصول است؛ CONNECTED فقط با egress واقعی.
- **۱۲ (VLESS/SS):** همان مسیر sing-box سالم؛ کش DNS + egress race قبلاً مشترک‌اند. تأخیر خاصی در آن مسیرها با شواهد لاگ یافت نشد — پس دست‌نخوردند (قانون: بدون شواهد، دست‌کاری ممنوع).
- **۱۳ (disconnect):** OVPN ~0.25–0.5s (finalize پس از آزاد شدن TUN، v113)؛ مسیر sing-box بلافاصله `closeService` + `stopSelf` و UI همان لحظه STOPPED می‌شود؛ Cancel در دیالوگ auth جلسهٔ در جریان را قطع می‌کند.
- **۱۴ (stability):** reconnect پس از drop، backoff، network-listener و keepalive 25s موجود و سالم‌اند؛ فقط حذف حلقه‌های بی‌نهایت و داوری تک-TUN تقویت شد.
- **۱۵ (safe mode):** مکانیزم markUiAlive (v2.9.23) باقی است؛ با FIX-3 تکرار teardown (منبع پیام‌های crash-loop در لاگ) حذف شد.
- **۱۶ (سرعت):** اعداد هدف فقط با لاگ `stage timing` دستگاه شما قابل تأیید نهایی‌اند؛ تحلیلی: OVPN تا شروع هسته ≤~4s (بدترین حالت؛ حالت سالم ~2–3s)، WG resolve ≤3s، قطع ≤1s.
- **۱۷ (UI/state):** Home/QS از وضعیت تجمیعی واقعی (v113) می‌خوانند؛ دیالوگ auth هنگام اتصال freeze نمی‌کند (همه چیز coroutine/non-blocking).
- **۱۸ (تست‌ها):** **۲۸۰ تست، صفر شکست** (release+debug شمارش جدا) — شامل تست‌های جدید: `TunPrefixNormalizationTest` (۶)، `OpenVpnCredsDirectiveTest` (۵، شامل «هیچ فایلی ساخته نمی‌شود») و به‌روزرسانی قراردادها در `OtaredCoreTest`/`CredsMarkersTest`. مواردی که **روی دستگاه قابل تأیید نیستند** (سرور/دستگاه/شبکهٔ واقعی: handshake واقعی، reject هم‌زمان واقعی، transition وای‌فای): صادقانه «تأییدنشده» — نیازمند لاگ اجرای شما.
- **۱۹ (قواعد):** TLS/validation دست‌نخورده؛ بدون hardcode creds؛ لاگ فقط طول فیلدها؛ بدون تیک/وضعیت فیک؛ بدون TODO جاگذاشته.

## ۳) یادداشت محیطی (شفافیت)
در میانهٔ این session سندباکس بازیابی شد و برخی فایل‌های untracked (از جمله چند فایل data/trade و دو تست قدیمی) به نسخه‌های کهنه برگشتند. همه با مقایسه با بکاپ ترمیم شدند و دو فایل قدیمی که API جدید را صدا نمی‌زدند (`TradingMonitors` ۲ نقطه، `TradeUpgradesTest`) به API فعلی core (`TradeIntelPro`) تطبیق داده شدند. کل درخت حالا با ۲۸۰ تست سبز کامپایل و بیلد می‌شود.

## ۴) رفت‌نمای تست روی دستگاه
1. **WG با کانفیگ /32** (همان که قبلاً خطای IPv4 می‌داد) → باید تا CONNECTED برود؛ لاگ باید `tun established` را بدون خطای `need one more IPv4` نشان دهد.
2. OpenVPN: import کانفیگ user/pass دار → دیالوگ creds فوراً باز می‌شود؛ تایپ → Connect → حلقهٔ چرخان → سبزِ تیک پس از CONNECTED واقعی؛ kill اپ → connect دوباره → بدون پرسش دوباره (prefill).
3. رمز اشتباه → قرمز + پیام؛ لاگ `auth FAILED witnessed`.
4. قطع → idle ظرف ~1s؛ Home/QS وضعیت واقعی.
5. لاگ `stage timing` را برای مقایسهٔ اعداد قبل/بعد برایم بفرستید.

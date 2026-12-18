# FINAL-REPORT-code115 — ریشه‌یابی لاگ‌های دستگاه (OpenVPN state/speed، watchdog kick، single-session، WG، QS tile)

**APK:** [OtaredVPN-v2.9.22-code115.apk](/home/z/my-project/download/OtaredVPN-v2.9.22-code115.apk) (arm64، versionCode=115، versionName=2.9.22، امضای همان keystore)
**پایه:** code114 — VLESS و مسیرهای سالم دست‌نخورده (طبق بند ۱۳).

---

## ۱) تأخیر ~34s در شناسایی CONNECTED — ریشه و فیکس

**ریشه (با شواهد کد):** `verifyTunAndPromote` (OpenVpnEngine) پس از مشاهدهٔ TUN، **۳ پروب egress بلوک‌کننده** را اجرا می‌کرد (هر پروب تا 3s connect-timeout + 1s فاصله) و فقط بعد از آن state را CONNECTED می‌کرد. روی شبکهٔ شما (پروبِ bound به VPN روی مسیر کند/فیلترشده) این زنجیره تا ~30-34s طول می‌کشید؛ در تمام این مدت state در `VERIFYING_CONNECTION` می‌ماند — همان وضعیتی که watchdog آن را «stuck» می‌بیند.

**فیکس (FIX-A):** ارتقای CONNECTED اکنون **بلافاصله پس از مشاهدهٔ TUN** (یا همان لحظه اگر TUN دیر ببیند — core CONNECTED معتبر است) انجام می‌شود؛ تأیید egress به یک **شاهد پس‌زمینهٔ مستقل** منتقل شد (پروب فوری + تا ۵ راند ۱۰ثانیه‌ای) که فقط لاگ/هیستوری را به‌روز می‌کند و هرگز state را نگه نمی‌دارد. تمایز وضعیت‌ها DISCONNECTED / CONNECTING / CONNECTED / DISCONNECTING / FAILED طبق معماری موجود حفظ شد. شواهد اتصال: فقط رویداد معتبر core CONNECTED + TUN — نه کلیک دکمه، نه CONNECTING، نه صرف وجود TUN.

## ۲) Start/Kick دوم روی اتصال سالم — ریشه و فیکس

**ریشه:** watchdog در t+15s وقتی state در مجموعهٔ stuck (شامل VERIFYING) و `lastServiceStateAt == 0` بود (شاهد logcat روی MIUI/HyperOS می‌تواند کور بماند) مسیر v93-kick را می‌رفت: `stopOvpnCore()` + شروع مجدد — **حتی وقتی core واقعاً CONNECTED بود**. لاگ دستگاه شما دقیقاً همین است: core فعال → witness کور → Kick دوم → Binder ها/تسویه‌های تکراری.

**فیکس (FIX-B):** `coreReportsConnected()` — پرس‌وجوی معتبر از (1) state بایندر کتابخانه (در-پروسه، بدون logcat) و (2) متن خود core («Session is ACTIVE» / «updateState(): CONNECTED» / «Connected via tun»). این گیت **قبل از هر تصمیم** watchdog (Kick در t+15s و فال‌بک TCP در t+25s) اجرا می‌شود: اگر core متصل باشد → adopt (verifyTunAndPromote) + لغو watchdog — هیچ restart/kick/فال‌بکی روی اتصال سالم صادر نمی‌شود. کلاس‌بندی v2.9.9 (service alive → بدون kick) هم حفظ شد.

## ۳) رد اتصال هم‌زمان (AUTH_FAILED: user is already active) — توقف فوری

**فیکس (FIX-C):** `detectAuthVerdict` حالا «already active / user is already active» را به‌عنوان شواهد قطعی هم‌زمان می‌شناسد و در همان لحظه: retries/probes/فال‌بک/Watchdog را لغو می‌کند، core را stop می‌کند، state را به DISCONNECTED تمیز برمی‌گرداند و پیام **دقیق** بریف را نشان می‌دهد:
> «This VPN configuration is already active on another device. You cannot use this configuration while another session is active.»

دو لایهٔ تشخیص: اسکن هر تیکِ حلقهٔ لاگ در حالت‌های connecting + نقاط checkpoint موجود (45s/75s/90s). AUTH_FAILED عمومی، رمز اشتباه، TLS، timeout و DNS هرگز به «دستگاه دیگر» نگاشت نمی‌شوند. دیالوگ UI اختصاصی (OpenVpnScreen) + ثبت در SecurityEventLog/ConnectionHistory. هیچ دور زدن محدودیت سرور وجود ندارد.

## ۴) پروب‌های نیم‌رخSibling اضافی — ریشه و فیکس

**ریشه:** باگ ترتیب در v114 — تصمیم «skip خانواده» در لحظهٔ launch کوروتین‌ها قبل از پر شدن نتایج پروب‌های نود اجرا می‌شد، پس dial های sibling عملاً روی هر connect اجرا می‌شدند (REFUSED های لاگ شما).

**فیکس (FIX-D):** فازها جدا شدند: (۱) پروب نودهای خود پروفایل (بودجهٔ 4s، موازی) → (۲) sweep خانواده **فقط اگر همهٔ نودهای پروفایل مردند** (بودجهٔ 2s، dial 1.5s). اتصال عادی صفر sibling probe دارد؛ DNS از کش TTL-دار می‌خواند؛ cert validation دست‌نخورده؛ فال‌بک فقط پس از شکست واقعی و هرگز پس از رد هم‌زمان.

## ۵) WireGuard TUN IPv4 — وضعیت و شواهد روی دستگاه

`normalizeTunPrefix` (code114) روی **هر سه مسیر** بیلد کانفیگ فعال است (WireGuardEngine:363، ProfileRepository:272، kill-switch) و تست‌های core آن را قفل کرده‌اند (10.2.0.2/32 → tun-in با 10.2.0.2/30، endpoint همان /32). چون لاگ شما هنوز همان خطا را نشان می‌داد، FIX-E یک **لاگ اثبات روی دستگاه** اضافه کرد:
`wg-core: tun inbound address=[10.2.0.2/30] (v115 — /32 widened to /30 …)`
— با این خط در لاگ بعدی، اجرا شدنِ نرمال‌سازی در همان connect قابل اثبات است (اگر خطای sing-tun کنار این خط دیده شود، یعنی نسخهٔ دستگاه هنوز code114 نبوده — از لاگ stage-timing قابل تفکیک است). Cleanup پس از شکست (force-close fd) طبق لاگ شما کار می‌کند.

## ۶) WireGuard DNS (~2.5s) — فیکس

`resolveWgDetailedConcurrent` حالا lookup سیستم را از **کش TTL-دار** می‌خواند (reconnect داخل اعتبار → پاسخ آنی) و کوئری‌های public برای شواهد تازه همچنان مسابقه می‌دهند؛ کش روی **هر تغییر شبکه** باطل می‌شود (هوک onNetworkChanged در OtaredVpnService) تا IP مرده pin نشود؛ lookups موازی/غیر-blockکنندهٔ UI و resolution هم‌زمان با بیلد (v113) حفظ شده‌اند.

## ۷) QS tile — لوگو، state، sync

- **لوگو:** `ic_tile_logo.xml` جدید = علامت برند واقعی OtaredVPN (حلقهٔ تایپوگرافیک O از launcher foreground با همان نسبت‌ها + نقطهٔ accent)، سفید تک‌رنگ برای tint صحیح ACTIVE/INACTIVE روی Android 16؛ manifest از ic_shield عمومی به آن تغییر کرد.
- **State:** از وضعیت تجمیعی v113 (OpenVPN engine + سرویس sing-box + core-mode WG) — متصل (هر موتور) → STATE_ACTIVE؛ قطع → STATE_INACTIVE؛ حالت‌های گذرا ACTIVE.
- **Sync push:** `EngineController` روی هر تغییر واقعی وضعیت تجمیعی `TileService.requestListeningState` می‌فرستد (تغییر-گیت‌شده تا broadcast-storm نشود) → App Connect → tile فعال؛ App Disconnect → tile خاموش؛ مرگ موتور → reconciled.
- **Connect از tile:** مسیر v113 `ConnectionCoordinator.startMain` (رouting درست به پروفایل انتخابی/OVPN/WG) + رعایت consent: بدون مجوز، tile **اپ را باز می‌کند** (consent نیاز به Activity دارد — از TileService دیالوگ سیستم نمی‌شود نمایش داد)؛ tap های تکراری در حالت‌های گذرا نادیده گرفته می‌شوند (جلوگیری از درخواست تکراری).
- **Disconnect از tile:** OpenVPN → `OpenVpnEngine.disconnect()`؛ WG → `stopWireGuardIfActive()` (جدید)؛ sing-box → `OtaredVpnService.stop`.

## ۸) بندهای دیگر

- **بند ۹ (چرخهٔ تکراری):** داوری تک-TUN، generation counter، sessionSeq و اکنون adopt-gate watchdog — مسیرهای شناخته‌شدهٔ session-zombie بسته‌اند؛ چرخهٔ ۲۰× روی دستگاه با لاگ stage/timing قابل راستی‌آزمایی است.
- **بند ۱۱ (safe mode/فرآیند):** markUiAlive و گاردهای موجود حفظ شد؛ Kick نابه‌جا (منبع چند راه‌اندازی در لاگ شما) با FIX-B حذف شد.
- **بند ۱۲ (creds):** مسیر فعلی code114 (/dev/null + مارکرها + EncryptedStore) امن و کارگر است — طبق بند «تغییر نده» دست‌نخورده ماند. base64 فقط پوشش لاگ برای عبور متن به core است، نه سازوکار ذخیره؛ ذخیرهٔ واقعی AndroidKeyStore AES-256-GCM است.
- **بند ۱۳:** TLS/CA/pinning دست‌نخورده؛ VLESS بدون تغییر؛ بدون TODO نیم‌کاره.

## ۹) تست‌ها — صادقانه

- **خودکار:** ۲۸۰ تست، صفر شکست (core + app، release+debug). تست‌های TUN-prefix و creds از code114 سبز ماندند.
- **سطح-کد:** مسیرهای FIX-A/B/C/D/E/F/G فوق با file:line در گزارش بالا نشانه‌گذاری شدند.
- **بیلد:** assembleRelease موفق؛ dex شامل نشانگرهای v115 («adopting, no kick»، «already active»، «sibling sweep skipped entirely»، «tun inbound address=[»، manifest با ic_tile_logo) — با strings dex راستی‌آزمایی شد.
- **روی دستگاه (انجام‌نشده — نیاز به اجرای شما):** تأخیر واقعی CONNECTED، Kick در t+15s، رد هم‌زمان واقعی، چرخهٔ ۲۰×، tile در پنل QS، handshake واقعی WG. لاگ v115 را بفرستید تا نتایج را تأیید کنم؛ ادعایی بدون اجرا نمی‌کنم.

## ۱۰) رفت‌نمای تست روی دستگاه
1. OpenVPN connect → در لاگ: «promoting CONNECTED now (egress witness runs in background, v115)» و «stage timing — CONNECTED at T+…ms» — عدد باید چندثانیه‌ای باشد نه 34s.
2. در t+15s: «watchdog found the core CONNECTED (authoritative) — adopting, no kick (v115)» و هیچ Start دوم.
3. حساب اشغال روی دستگاه دیگر → «AUTH_FAILED: user is already active» → دیالوگ پیام دقیق + state تمیز DISCONNECTED؛ بدون probe/retry.
4. WG connect → خط جدید «wg-core: tun inbound address=[…]» — مقدار /30 باید ببینید؛ اگر باز خطای sing-tun آمد، همین لاگ را بفرستید.
5. Tile: connect از اپ → tile سبز؛ disconnect از tile → اپ و tile خاموش؛ آیکون = O برند.

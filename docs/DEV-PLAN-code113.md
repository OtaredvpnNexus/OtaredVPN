# DEV-PLAN code113 — بهینه‌سازی اتصال بر پایهٔ نسخهٔ سالم v2.9.22 (code112)

**نسخهٔ مرجع:** code112 (OpenVPN سالم و متصل — دست‌نخوردنی). **هدف:** بند‌های ۲ تا ۷ بریف کاربر، بدون هیچ تغییر ظاهری در UI.
**قانون طلایی بریف:** پایداری از سرعت مهم‌تر است؛ هر تغییر کوچک، مستدل با شواهد کد/لاگ، و قابل بازگشت.

## ۰) پشتیبان‌گیری
- تگ گیت `code112-base` روی درخت تمیز + کپی فایل‌های مشمول ویرایش در `backup-code112/`.

## ۱) شواهد تحلیل اولیه (سورس code112، بدون حدس)

### یافتهٔ A — نمایش وضعیت OpenVPN در صفحهٔ اصلی (بند ۲)
- `HomeScreen.kt:90` و `OtaredTileService.kt:16/24` فقط `EngineController.serviceStatus` را می‌خوانند؛ این فلو فقط سرویس sing-box را ردیابی می‌کند (`OtaredVpnService`).
- جلسهٔ OpenVPN در پروسهٔ جدا `:openvpn` اجرا می‌شود و حالتش فقط در `OpenVpnEngine.state` است (`OpenVpnEngine.kt:65-66`). نتیجه: با اتصال OpenVPN، صفحهٔ اصلی «Disconnected» می‌ماند؛ حلقهٔ چرخان (HaloRing) و رنگ سبز هرگز فعال نمی‌شوند. WG چون core-mode داخل sing-box است نمایشش درست است.
- UI از قبل همهٔ عناصر لازم را دارد (`HaloRing`, `StatusChip`, متن‌های Connecting/Connected) — فقط «منبع وضعیت» باید تجمیعی شود. هیچ گرافیک جدیدی لازم نیست.

### یافتهٔ B — اتصال هم‌زمان دو کانفیگ ممکن است (بند ۴)
- صفحات مستقیماً موتور را صدا می‌زنند: `WireGuardScreen.kt:83/91`، `OpenVpnScreen.kt:101/205/341` — بدون توقف موتور دیگر. ConnectionCoordinator فقط در مسیر دکمهٔ اصلی و KillSwitchManager استفاده می‌شود.
- `ConnectionCoordinator.kt:159-164`: `stopOpenVpnIfActive` فقط CONNECTED/CONNECTING را می‌بندد — PREPARING/ESTABLISHING_TUNNEL/VERIFYING_CONNECTION از قلم می‌افتد.
- `WireGuardEngine.connect` فقط سرویس :openvpn را stop می‌کند (v90، خط 129) ولی منتظر آزاد شدن TUN نمی‌ماند؛ `OpenVpnEngine.connect` اصلاً WG را متوقف نمی‌کند.

### یافتهٔ C — قطع اتصال کند OpenVPN (بند ۵)
- `OpenVpnEngine.disconnect` (خط 1953-1997): پس از STOP، حالت UI در DISCONNECTING می‌ماند تا اکؤ DISCONNECTED از طریق شاهد logcat برسد (تأخیر ذاتی ≥۱s؛ همین شاهد قبلاً رویدادهای binder را جا انداخته بود). حلقهٔ موجود ۸×۲۵۰ms فقط TUN را «ثبت» می‌کند، نه finalize.
- WG: `OtaredVpnService.stop` مستقیم `requestStop()` می‌زند (خط 89-104) — بدون تأخیر مصنوعی؛ فقط teardown داخلی sing-box طول می‌کشد. نیازی به تغییر پرخطر ندارد.

### یافتهٔ D — اتصال کند (بند ۶)
- **OpenVPN — غول اصلی:** `remotePrecheck` (`OpenVpnEngine.kt:601-728`) کاملاً ترتیبی است: DNS سیستم + query عمومی 3s → تا ۴ نود × (UDP probe + TCP dial تا 3s + probe 2.5s) → ۶ dial خانواده → alt-ports → PKI handshake (3s+3s) به‌ازای هر کاندیدا. مجموع واقعی ۲۰–۵۰s. در همان حال هستهٔ OVPN پس از استارت در ۱.۳s CONNECTED شده بود (لاگ دستگاه 20:59).
- **WireGuard:** مسیر connect لاغر است (v105/v106)؛ تنها تأخیر باقی‌مانده resolve موازی‌نشدهٔ endpoint: `ServerAddressResolver.resolveWgDetailed` (`ServerAddressResolver.kt:50-56`) carrier سپس public (۲ سوکت × 2.5s) به‌صورت سری → بدترین حالت ~۸s.
- هیچ Sleep مصنوعی در مسیر اتصال دو موتور باقی نیست (v76/v78/v2.9.22-fast قبلاً حذف کرده‌اند).
- زمان‌سنجی هر مرحله لاگ نمی‌شود → بند «زمان هر مرحله جدا ثبت شود» فعلاً برآورده نیست.

### یافتهٔ E — credentials فقط در حافظه (بند ۷)
- `OpenVpnEngine.kt:189-197`: `profileCreds` فقط ConcurrentHashMap در حافظه — با مرگ پروسه می‌پرد؛ دوباره پرسیدن پس از ری‌استارت اجتناب‌ناپذیر است.
- دیالوگ creds موجود است (`OpenVpnScreen.kt:324-351`) ولی خالی باز می‌شود؛ import هنگام نیاز، فقط هشدار متنی می‌دهد (`OpenVpnScreen.kt:277-279`) و فیلد ورودی ندارد.
- `EncryptedStore` (AndroidKeyStore AES-256-GCM، `EncryptedStore.kt`) آماده است — همان زیرساخت subscription URLها. هرگز لاگ نمی‌شود (موتور فقط طول را لاگ می‌کند: خط 1329-1332).

## ۲) تغییرات برنامه‌ریزی‌شده (v113 — مرحله‌ای و بازگشت‌پذیر)

| # | فایل | تغییر | بندهای بریف |
|---|---|---|---|
| 1 | `engine/UiStatusMapper.kt` (جدید) | تابع خالص نگاشت (serviceStatus, ovpnState, wgState) → ServiceStatus تجمیعی | ۲، ۹ |
| 2 | `engine/EngineController.kt` | فلو `uiStatus` + `uiConnectedAt()` — تجمیع واقعی هر دو موتور | ۲، ۹ |
| 3 | `ui/home/HomeScreen.kt`، `engine/OtaredTileService.kt` | فقط تعویض منبع داده به `uiStatus` — صفر تغییر بصری | ۲ |
| 4 | `ui/MainActivity.kt` + `ConnectionCoordinator` | `toggleMainConnection` بر پایهٔ وضعیت تجمیعی؛ stop به موتور مالک route می‌شود | ۲، ۴ |
| 5 | `ConnectionCoordinator.kt` | پوشش کامل حالت‌های فعال در `stopOpenVpnIfActive` | ۴ |
| 6 | `WireGuardEngine.kt` / `OpenVpnEngine.kt` | داوری تک-TUN در ابتدای هر connect (توقف موتور دیگر + انتظار محدود) | ۳، ۴ |
| 7 | `OpenVpnEngine.disconnect` | finalize فوری پس از آزاد شدن TUN (بدون انتظار اکو) | ۵ |
| 8 | `OpenVpnEngine.remotePrecheck` | موازی‌سازی probe ها + بودجهٔ کل ۶s + حفظ تمام verdict ها | ۶ |
| 9 | `ServerAddressResolver.resolveWgDetailedConcurrent` (جدید) | carrier ∥ public با بودجهٔ 3s؛ تابع قدیم دست‌نخورده | ۳، ۶ |
| 10 | دو موتور | لاگ زمان‌سنجی هر مرحله (`wg-core: stage timing …`، `ovpn: stage timing …`) | ۶، ۸ |
| 11 | `data/OvpnCredentialsStore.kt` (جدید) | ذخیرهٔ امن per-profile روی EncryptedStore با sink تزریق‌شدنی (تست‌پذیر) | ۷ |
| 12 | `OpenVpnEngine.connect` | زنجیرهٔ creds: پارامتر → حافظه → ذخیرهٔ دائم؛ ذخیرهٔ خودکار هنگام ورود | ۷ |
| 13 | `OvpnRepository.remove` | پاک‌سازی creds پروفایل حذف‌شده | ۷ |
| 14 | `OpenVpnScreen` (import dialog + creds dialog) | جمع‌آوری creds هنگام import وقتی نیاز است؛ prefill در دیالوگ اتصال — با همان اجزای موجود | ۷ |

**ممنوع در این نسخه:** تغییر رنگ/اندازه/چیدمان/انیمیشن؛ دست‌کاری هستهٔ ovpn3 یا libbox؛ حذف pre-flight ها (فقط موازی‌سازی/بودجه)؛ تغییر منطق egress-gate سالم.

## ۳) تست‌ها (بند ۱۰)
- `UiStatusMapperTest` (JUnit خالص) — همهٔ ترکیب‌های وضعیت.
- `OvpnCredentialsStoreTest` (sink در حافظه) — ذخیره/خواندن/حذف، بدون لو در لاگ.
- کل مجموعهٔ قبلی (۲۲۷) باید سبز بماند؛ سپس بیلد و امضای code113 و dex-verify مارکرهای جدید.

## ۴) سنجهٔ موفقیت
- Home/QS هنگام اتصال OpenVPN: چرخان → سبز، قطع → برچسب واقعی (بدون تغییر ظاهر).
- connect OpenVPN از وارد کردن تا شروع هسته: از ~۲۰–۵۰s به ≤~۶s (bودجهٔ precheck) — اندازه‌گیری با لاگ stage-timing در شرایط یکسان قبل/بعد.
- قطع OpenVPN: finalize ≤~۱s پس از آزاد شدن TUN.
- هیچ مسیری نمی‌تواند دو TUN هم‌زمان بسازد؛ پس از قطع، پروفایل دوم تمیز وصل می‌شود.
- creds یک‌بار برای همیشه در EncryptedStore؛ بعد از ری‌استارت پروسه هم بدون پرسش دوباره.

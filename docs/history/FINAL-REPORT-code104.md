# گزارش بازیابی v104 — بازگشت مسیر WireGuard به رفتار دقیق code100

## درخواست کاربر
«وایرگارد با code100 وصل می‌شد، الان وصل نمی‌شود؛ اگر نمی‌توانی درست کنی، به code100 برگرد.»
اقدام انجام‌شده: **بازیابی هدفمند** — مسیر WG دقیقاً به رفتار verified code100 برگردانده شد، بدون downgrade کل برنامه و بدون از دست رفتن فیکس‌های OpenVPN (v103).

## شواهد پایه (از دِکسِ APKها، نه حدس)
| شاخص | code100 | code101 | code103 | code104 |
|---|---|---|---|---|
| رشته‌ی `domain_resolver` در دِکس | **0** | **0** | 1 (افزوده‌ی v102) | **0** |
| probe دست‌داد قبل از هر جلسه | بله | بله | خیر (gate v102) | **بله** |
| MTU خام کاربر | بله (`bytes, tun-mtu=`) | بله | خیر (cap 1420) | **بله** |
| `startup-race guard` (فیکس OpenVPN v103) | — | — | 1 | 1 (حفظ شد) |

یعنی: کانفیگ و جریانی که در code100 واقعاً وصل می‌شد، **بدون** `route.default_domain_resolver`، با probe قبل از هر جلسه و با MTU خام بود — و سه تغییر v102 از این رفتار فاصله گرفته بود. الان همه به حالت code100 برگشته‌اند (تأیید در دِکس code104: رشته‌ی domain_resolver = 0).

## تغییرات v104
1. `WireGuardEngine.kt` — gate «فقط روی تلاش دوم» حذف شد؛ probe دست‌داد واقعی دوباره **قبل از هر جلسه** اجرا می‌شود (ترتیب دقیق code100: probe → تزریق endpoint برنده → build → start).
2. `WireGuardEngine.kt` — `mtu = SettingsRepository.tunMtu` خام (code100 با mtu=9000 هم وصل می‌شد؛ cap 1420 حذف شد).
3. `SingBoxConfigBuilder.kt` — `default_domain_resolver` حذف شد (شکل دقیق کانفیگ verified-era).
4. تست‌ها هماهنگ شدند: `WgConfigV102Test` و `ProtocolConfigGenTest` اکنون «حضور نداشتن» DDR را گارد می‌کنند (با ذکر دلیل دِکسی).
5. `versionCode = 104`.

## حفظ‌شده‌ها
- فیکس‌های OpenVPN v103 (core-activity gate برای ریس DISCONNECTED آغازین + سفید‌لیست tls-version-min/remote-random/static-challenge) دست‌نخورده ماندند.
- coreLogFile برای WG ماند (فقط ابزار تشخیص؛ اثری روی پروتکل ندارد — لاگ بعدی شما decisive خواهد بود).
- UI/UX، VLESS/Hysteria/Xray/sing-box، دیتا و کلیدها: بدون تغییر.

## بیلد و تست
- `:core:test` → **۲۶۶ تست، صفر شکست**.
- `:app:assembleRelease` → BUILD SUCCESSFUL؛ `versionCode=104` تأیید شد.

## تست عملکردی و محدودیت صادقانه
- هندشیک واقعی روی دستگاه/سرور از sandbox ممکن نیست؛ تست device-side با شماست.
- اگر با code104 تونل WG باز هم وصل نشد: همان تونل را با **code100 خام** (فایلش در download/ موجود و دست‌نخورده است) امتحان کنید — رفتار دو نسخه اکنون در سطح کانفیگ و جریان یکسان است؛ اگر code100 هم وصل نشد، مشکل سرور/اکانت است نه اپ. در هر دو حالت از «هم‌رسانی گزارش» لاگ بفرستید — حالا مسیر WG هم core.log دارد و پاسخ قطعی می‌دهد.
- یادآوری از جلسه‌ی قبل: session ناموفقِ لاگ، تونل دیگری بود (→ 81.28.254.107) که سرورش initiation را بی‌جواب گذاشت؛ session موفقِ code100 به .71 وصل می‌شد.

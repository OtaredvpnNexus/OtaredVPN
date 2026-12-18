# گزارش تحلیل و رفع مشکل OpenVPN — code 100

**APK:** [OtaredVPN-v2.9.22-code100.apk](/home/z/my-project/download/OtaredVPN-v2.9.22-code100.apk) (70.4 MB, arm64, versionCode=100)

---

## ۱) ریشه‌یابی دقیق از لاگ شما

لاگ سه نشانه‌ی متمایز داشت که هر کدام جداگانه بررسی شد:

- **`Creds: UsernameEmpty/PasswordEmpty`** — طبیعی است، علت نیست. دروازه‌ی creds (v97) در `OpenVpnEngine.kt:1048-1060` فقط وقتی پروفایل `auth-user-pass` داشته باشد creds می‌خواهد؛ پروفایل شما ندارد، پس ارسال خالی by-design است.
- **کرش SIGABRT** (`beginBroadcast() called while already in a broadcast` در `:openvpn`) — واقعی بود اما باورت به bytecode: کلاس `OtaredSafeCallbackList` در AAR نسخه‌ی otared3 **فعال است** (`new OtaredSafeCallbackList` در `ConnectionStateVpnService` و `StateDelegate` تأیید شد). خط کرش بافر شما متعلق به ساعت 00:30 و سشن قبلی (pid 7226) بود، نه سشن فعلی (pid 21853). این کرش دیگر ساختاری رخ نمی‌دهد.
- **«no core event 75s»** — این ریشه‌ی اصلی و یک باگ واقعی سمت کلاینت بود (بخش ۲).

## ۲) ریشه‌ی اصلی: پارسر وضعیت کور بود

موتور، وضعیت core را از logcat می‌خواند ولی فیلترش فقط خطوط **پروسه‌ی اصلی** (`Process.myPid()` = 18829) را می‌پذیرفت. سرویس OpenVPN در پروسه‌ی `:openvpn` (pid 21853) اجرا می‌شود و خطوطش — `updateState(): CONNECTING`، `TRANSPORT_ERROR`، `VERIFY OK` — هرگز match نمی‌شدند. نتیجه: موتور ۷۵ ثانیه کور ماند و در پایان پیام غلطِ «core did not respond» داد، در حالی که core مدام داشت TRANSPORT_ERROR گزارش می‌کرد. ضمناً مسیر AIDL هم به‌خاطر بازسازی callback-list در هر start intent ناموثق است.

## ۳) فیکس‌های اعمال‌شده (code 100)

1. **فیکس pid gate** — پارسر حالا خطوط هر دو پروسه (اصلی + `:openvpn`) را می‌پذیرد؛ وضعیت واقعی core به UI می‌رسد و دیگر «وصل‌شدن بی‌پایان» نداریم.
2. **ثبت شواهد تعیین‌کننده** — خطوط `EVENT(Error)` و مارکر `VERIFY OK` از logcat اسکرپ و در verdict نهایی استفاده می‌شوند.
3. **پیام خطای دقیق و صادقانه** — به‌جای «core did not respond» حالا می‌بینید: «Server reachable (TLS cert verified) but the session is closed during the handshake on every remote — … not a client fault» + راه‌حل‌های عملی.
4. **rebind محدود در t+12s** — اگر ثبت AIDL بعد از start جا افتاد باشد، یک‌بار ثبت مجدد انجام می‌شود تا موتور کور نماند.
5. **لاگ `tlsCryptInText`** — در خط creds gate معلوم می‌شود پروفایل tls-crypt دارد یا نه (کلیدی برای تشخیص فیلترینگ).

## ۴) تحلیل فنی اتصال‌نشدن OpenVPN — چرا سرور قطع می‌کند

الگوی لاگ شما کاملاً معتبر است: روی همه‌ی پورت‌ها (TCP 4580/8080/5212 و UDP 2500) هندشیک TLS شروع می‌شود، گواهی سرور `*.iranmehr.ir` **تأیید می‌شود** (یعنی سرور زنده و پاسخ‌گوست)، و سپس در TCP بعد از ~۰.۴ ثانیه EOF و در UDP سکوت کامل تا KEEPALIVE_TIMEOUT می‌آید. این الگو = قطع عمدی در میانه‌ی هندشیک؛ دو عامل ممکن: **فیلتر جامب** (OpenVPN بدون tls-crypt، کنترل‌چنل و گواهی سرور را **خوانا** رد و بدل می‌کند — امضای شناخته‌شده‌ی DPI) یا مشکل سمت سرور/پرووایدر. کلاینت نمی‌تواند سروری را که قطع می‌کند وادار به پاسخ کند — این محدودیت فیزیکی است، نه باگ نرم‌افزار.

## ۵) راه‌های واقعی وصل‌شدن (به ترتیب اثربخشی)

1. **از پشتیبانی سرویس فایل OpenVPN با `tls-crypt` بخواهید** — کنترل‌چنل را رمز می‌کند و دقیقاً همین الگوی قطع را خنثی می‌کند. (در لاگ جدید، خط `creds gate` مقدار `tlsCryptInText` را نشان می‌دهد.)
2. **با اینترنت موبایل تست کنید** — اگر روی WiFi قطع می‌شود و روی دیتا وصل شد، فیلترینگ مسیرِ آن اپراتور است.
3. **WireGuard همان سرور** — در لاگ شما روی همان host (81.28.254.71) وصل شد و egress تأیید شد؛ تا رفع OpenVPN از آن استفاده کنید.
4. اگر پرووایدر creds می‌دهد، دروازه‌ی v97 از این نسخه پیام شفاف «profile requires username/password» می‌دهد — وایرگارد و OpenVPN هر دو مسیر مستقل دارند.

## ۶) تأییدهای بیلد code100

- تست‌های core و Robolectric اپ: سبز — `BUILD DONE`
- dex: `OtaredCredsHook`=2 ✓ · `OtaredSafeCallbackList` در dex ✓ · ریمپ `android-cb`=0 ✓
- badging: `versionCode='100' versionName='2.9.22'`، `arm64-v8a` ✓
- نصب روی code99 بدون حذف داده مجاز است؛ در صورت هر رفتار غیرمنتظره نصب تمیز بزنید. تست: یکبار OpenVPN را وصل کنید و از «هم‌رسانی گزارش» لاگ بفرستید — حالا باید وضعیت واقعی (و در صورت قطع، علت دقیق) را ببینید.

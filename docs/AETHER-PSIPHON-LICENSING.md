# بررسی حقوقی و مجوزهای نرم‌افزاری موتورهای Aether و Psiphon (AGPL-3.0 / GPL-3.0)

> **تذکر:** این سند یک تحلیل مهندسی انطباق مجوزهای متن‌باز (Open-Source License Compliance) بر اساس فایل‌های واقعی پروژه (`app/src/main/jniLibs/VENDORED_CORES.md`، `LICENSE` و ساختار APK) است و جایگزین مشاوره رسمی وکیل حقوقی نیست. در فاز اول، **هیچ فایلی از Aether و Psiphon حذف نشده** و وضعیت `Coming Soon` و ساختار فعلی آن‌ها دست‌نخورده باقی مانده است.

---

## ۱. موجودی فعلی هسته‌های بومی (Native Binaries) در APK

در نسخه `1.1.1 (Code 154)` فایل‌های بومی زیر درون APK بسته‌بندی شده‌اند:

| فایل داخل APK / سورس | حجم خام | منشأ ثبت‌شده | مجوز (License) | وضعیت فعلی در UI |
|---|---:|---|---|---|
| `lib/arm64-v8a/libbox.so` (`app/libs/libbox.aar`) | ~78.9 MB | `SagerNet/sing-box` v1.14.4 | **GNU GPL-3.0** | فعال (موتور OT و WireGuard) |
| `lib/arm64-v8a/libovpn3.so` (`local-maven/.../openvpn`) | ~7.2 MB | `OpenVPN/openvpn3` via `tim06/openvpn` | **GNU AGPL-3.0** (OpenVPN 3) | فعال (تب OpenVPN) |
| `lib/arm64-v8a/libaether.so` | ~18.0 MB | `Otared Multi-Core` (2.4.1-P76) / `Xray-core/Aether` | **GNU AGPL-3.0** | غیرفعال (`Coming Soon`) |
| `lib/arm64-v8a/libpsiphon-tunnel-core.so` | ~20.9 MB | `Psiphon-Labs/psiphon-tunnel-core` (via Otared Multi-Engine) | **GNU GPL-3.0** | غیرفعال (`Coming Soon`) |
| `assets/psiphon_servers.dat` + `.stamp` | ~317 KB | داده لیست سرور امضاشده Psiphon-Labs | **GNU GPL-3.0** (داده پروژه) | غیرفعال (`Coming Soon`) |

---

## ۲. الزامات قانونی GNU GPL-3.0 و GNU AGPL-3.0 در توزیع APK

### الف) آیا توزیع قانونی این دو موتور داخل OtaredVPN ممکن است؟
**بله، توزیع قانونی کاملاً ممکن است** — به شرطی که پروژه OtaredVPN تمام تعهدات کپی‌لفت (Copyleft) مجوزهای **GPL-3.0** و **AGPL-3.0** را رعایت کند.

### ب) نکته کلیدی سازگاری GPL-3.0 و AGPL-3.0
- پروژه **OtaredVPN** در حال حاضر تحت **GNU GPL-3.0** منتشر می‌شود (فایل `LICENSE`).
- باینری‌های `libaether.so` و `libpsiphon-tunnel-core.so` از طریق `ProcessBuilder` به‌عنوان **پردازش فرزند مستقل (Separate Process Exec)** اجرا می‌شوند و از طریق سوکت محلی `SOCKS5` (`127.0.0.1:1819` / `1822`) با `sing-box` ارتباط می‌گیرند (لینک مستقیم درون‌پردازشی / JNI ندارند).
- **مهم:** حتی در حالت اجرای پردازش جداگانه (Aggregate)، چون شما خود باینری‌های کامپایل‌شده `libaether.so` و `libpsiphon-tunnel-core.so` را **داخل APK خودتان توزیع (Convey) می‌کنید**، بخش ۶ از مجوزهای GPL-3.0 و AGPL-3.0 همچنان **به‌طور کامل بر آن باینری‌ها اعمال می‌شود**.
- همچنین اگر در آینده کد اختصاصی خود اپلیکیشن مستقیماً با کد AGPL-3.0 ترکیب (Combined Work) شود، مطابق بند ۱۳ GPL-3.0 و بند ۱۳ AGPL-3.0، مجوز کل ترکیب باید سازگار با AGPL-3.0 باشد (توزیع **بسته‌متن / Closed-Source** همراه با این باینری‌ها مجاز **نیست**).

### ج) چک‌لیست الزامات الزامی برای توزیع قانونی (Compliance Checklist)
برای اینکه توزیع APK حاوی `libaether.so` و `libpsiphon-tunnel-core.so` کاملاً قانونی باشد، رعایت موارد زیر **الزامی** است:

1. **ارائه سورس متناظر (Corresponding Source — GPL/AGPL Section 6):**
   - هر کاربری که APK را دریافت می‌کند باید به سورس دقیق نسخه‌ای که `libaether.so` و `libpsiphon-tunnel-core.so` از آن ساخته شده‌اند (و اسکریپت‌های بیلد مانند `compile-aether.sh` و `compile-psiphon.sh`) دسترسی داشته باشد.
   - صرفاً نوشتن لینک صفحه اصلی GitHub (اگر آن مخزن بعداً حذف یا تغییر کند) از نظر سخت‌گیرانه GPLv3 کافی نیست؛ بهترین عمل حقوقی، نگهداری یا میرور کردن تگ/کامیت دقیق سورس بالادستی (یا درج آرشیو/لینک کامیت پین‌شده + دستورالعمل دقیق بیلد) در صفحه انتشار است.
2. **حفظ اعلان‌های کپی‌رایت و متن کامل مجوزها (Sections 4 & 5):**
   - متن کامل **GNU GPL-3.0** و **GNU AGPL-3.0** باید در ریپازیتوری و در بخش *Settings → Open-source licenses* داخل خود اپلیکیشن (همراه با نام پروژه‌های `sing-box`، `OpenVPN 3`، `Aether` و `Psiphon`) درج شود. (در نسخه فعلی `strings.xml` فقط باید اطمینان حاصل شود که Aether و Psiphon نیز در متن `licenses_body` ذکر شده‌اند).
   - فایل `app/src/main/jniLibs/VENDORED_CORES.md` باید در بسته سورس حفظ شود.
3. **شفافیت تغییرات (Modification Notices):**
   - برای هر کتابخانه پچ‌شده (مثل `local-maven/io/github/tim06/openvpn/1.1.3-otared3` و `basevpnprotocols-1.1.0-otared3`) باید سورس دقیق پچ‌های اعمال‌شده (از جمله `OtaredCredsHook`، `OpenVPNLogger` و `OtaredSafeCallbackList`) نیز همراه سورس منتشر شود! *(نکته مهم حقوقی: در سورس فعلی فقط AAR کامپایل‌شده پچ‌شده در `local-maven` موجود است و سورس پچ‌ها در مخزن نیست — برای انطباق کامل با GPL/AGPL باید سورس آن پچ‌ها نیز منتشر شود).*
4. **ملاحظات فروشگاه‌ها (Google Play vs GitHub/Direct):**
   - **توزیع مستقیم / GitHub / F-Droid:** کاملاً سازگار با GPL-3.0 / AGPL-3.0 به شرط رعایت موارد ۱ تا ۳.
   - **توزیع در Google Play:** سیاست‌های Google Play مانعی برای GPLv3 ندارد، اما (الف) بسته‌بندی فایل‌های اجرایی باینری که از `nativeLibraryDir` با `ProcessBuilder` اجرا می‌شوند در اندروید ۱۰+ نیازمند `useLegacyPackaging = true` است (که حجم نصب را افزایش می‌دهد) و باید برای Android 15/16 الزام هم‌ترازی صفحات حافظه **16 KB Page Size** برای تمام `.so`ها بررسی شود؛ (ب) مجوز `QUERY_ALL_PACKAGES` نیازمند فرم توجیه رسمی VPN در Play Console است.
5. **بند شبکه AGPL-3.0 (Section 13):**
   - بند ۱۳ AGPL-3.0 مربوط به تغییر نرم‌افزار و ارائه آن به‌عنوان سرویس شبکه (Server-side SaaS) است. در کلاینت اندروید، چون APK مستقیماً به دست کاربر می‌رسد، الزام اصلی همان ارائه Corresponding Source طبق بخش ۶ است.

---

## ۳. گزینه‌های تصمیم‌گیری برای فازهای بعدی

| گزینه | مزایا | معایب / هزینه‌ها |
|---|---|---|
| **گزینه ۱: حفظ و فعال‌سازی واقعی (در فازهای بعد)** | تنوع موتور در شبکه‌های محدود؛ کد `CoreProcessHost` و `SingBoxConfigBuilder` از قبل پایه دارد | افزایش ~17 MB حجم دانلود APK (~39 MB روی دیسک)؛ الزام ارائه سورس دقیق Aether/Psiphon؛ نیاز به تست دستگاهی و رفع سیم‌کشی `coreSocksEndpoint` |
| **گزینه ۲: حذف از APK پایه و ارائه به‌صورت Plugin / بیلد جداگانه (Flavor)** | کاهش فوری ~35% حجم APK اصلی؛ ساده‌تر شدن انطباق لایسنس و بررسی 16KB page-size | نیازمند تعریف Gradle productFlavors (`standard` و `full`) |
| **گزینه ۳: حذف کامل در آینده** | کمترین حجم APK، کمترین سطح نگهداری و ریسک | از دست رفتن امکان استفاده آتی از Aether/Psiphon |

> **وضعیت فعلی در فاز اول:** طبق دستور شما، **هیچ تغییری در باینری‌ها، `CoreProcessHost` و وضعیت `Coming Soon` اعمال نشده است** تا پس از بررسی این مستند تصمیم نهایی را اتخاذ فرمایید.

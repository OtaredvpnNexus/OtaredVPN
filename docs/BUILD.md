# OtaredVPN — راهنمای کامل ساخت (Build)

## پیش‌نیازها

| ابزار | نسخه | توضیح |
|---|---|---|
| JDK | 21+ | برای Gradle و gomobile |
| Android SDK | platform 35 + build-tools 35.0.0 + platform-tools | `ANDROID_HOME` تنظیم شود |
| Android NDK | r28c | فقط برای ساخت libbox از سورس |
| Go | ≥ 1.25 | فقط برای ساخت libbox از سورس |
| Gradle | 8.10.2 (wrapper موجود است) | — |

## ساختار AAR موتور

فایل `app/libs/libbox.aar` (39MB، شامل arm64-v8a و armeabi-v7a) از سورس رسمی **sing-box v1.14.4** ساخته شده و در مخزن موجود است. تگ‌های ساخت (سازگار با build رسمی SFA):

```
with_gvisor, with_quic, with_wireguard, with_utls, with_clash_api,
badlinkname, tfogo_checklinkname0
```

(تگ `with_naive_outbound` حذف شد چون وابستگی cronet آن با Go جدید ناسازگار است و پروتکل Naive در دامنه پروژه نبود.)

### ساخت مجدد موتور (اختیاری)

```bash
# اسکریپت آماده: scripts/build_libbox.sh (در ریشه سندباکس)
go install github.com/sagernet/gomobile/cmd/gomobile@v0.1.13
go install github.com/sagernet/gomobile/cmd/gobind@v0.1.13
gomobile init
cd sing-box-source
gomobile bind -o libbox.aar \
  -target android/arm64,android/arm \
  -androidapi 24 -javapkg=io.nekohasekai -libname=box \
  -tags "with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api,badlinkname,tfogo_checklinkname0" \
  -ldflags "-X github.com/sagernet/sing-box/constant.Version=1.14.4 -X runtime.godebugDefault=multipathtcp=0,tlssha1=1 -checklinkname=0 -s -w -buildid=" \
  ./experimental/libbox
```

## ساخت APK

```bash
export ANDROID_HOME=/path/to/sdk
export JAVA_HOME=/path/to/jdk21
export OTARED_KEYSTORE=keystore/otared-release.jks     # مسیر keystore
export OTARED_KEYSTORE_PASS=****                        # رمز store
export OTARED_KEY_PASS=****                             # رمز کلید
export OTARED_KEY_ALIAS=otared

./gradlew :app:assembleRelease
# خروجی: app/build/outputs/apk/release/OtaredVPN-1.0.0-release.apk
```

کیستور نمونه پروژه: `keystore/otared-release.jks` با رمز خودتان (متغیرهای محیطی `OTARED_KEYSTORE_PASS` / `OTARED_KEY_PASS` — هرگز در سورس عمومی نوشته نمی‌شود؛ برای انتشار عمومی، یک keystore جدید بسازید و آن را منتشر نکنید).

```bash
keytool -genkeypair -keystore my-release.jks -alias otared \
  -keyalg RSA -keysize 2048 -validity 10950
```

## تست‌ها

```bash
./gradlew :core:test          # 23 تست واحد (پارسر، merge، usage header، wg conf)
./gradlew :core:genSamples -PoutDir=samples   # تولید کانفیگ نمونه
# اعتبارسنجی با موتور واقعی:
sing-box check -c samples/vless-reality.json   # و بقیه...
```

## AAB (در صورت نیاز)

```bash
./gradlew :app:bundleRelease
# خروجی: app/build/outputs/bundle/release/
```

## نکات دیسک/حافظه در محیط محدود

ساخت کامل libbox روی 2 هسته/4GB/8GB دیسک با دو اجرای جدا (arm64 و arm) انجام شد تا پیک مصرف دیسک پایین بماند؛ روی ماشین معمولی یک دستور کافی است.

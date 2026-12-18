# OTARED release R8 keep rules (v2.1.1 — tight JNI & serialization preservation)

# ---- gomobile libbox JNI bridge: classes & callback interfaces bound by NAME ----
-keep class io.nekohasekai.** { *; }
-keep class go.** { *; }
-keep class * implements io.nekohasekai.libbox.** { *; }
-dontwarn go.**
-dontwarn io.nekohasekai.**

# ---- OpenVPN3 core + basevpn state machine (JNI + AIDL by name) ----
-keep class com.tim.** { *; }
-keep class de.blinkt.openvpn.** { *; }
-dontwarn com.tim.**
-dontwarn de.blinkt.openvpn.**

# ---- kotlinx.serialization (all @Serializable models across :core and :app) ----
-keepattributes *Annotation*, InnerClasses, Signature
-dontnote kotlinx.serialization.**
-keep,includedescriptorclasses class io.otared.**$$serializer { *; }
-keepclassmembers class io.otared.** { *** Companion; }
-keepclasseswithmembers class io.otared.** { kotlinx.serialization.KSerializer serializer(...); }

# ---- Keep Android EntryPoints & reflection-invoked notification class ----
-keep class io.otared.vpn.engine.OtaredVpnService { *; }
-keep class io.otared.vpn.engine.OtaredTileService { *; }
-keep class io.otared.vpn.engine.OtaredWidgetProvider { *; }
-keep class io.otared.vpn.engine.BoxCommandClient { *; }
-keep class io.otared.vpn.engine.DefaultNetworkMonitor { *; }

# Third-Party Notices — OtaredVPN

This file lists the open-source third-party components bundled with or referenced by OtaredVPN, their copyright attributions, upstream repositories, and license obligations.

---

## 1. Native VPN / Tunnel Cores & Binaries

### 1.1 sing-box (`libbox.aar`)
- **Upstream:** https://github.com/SagerNet/sing-box
- **License:** GNU General Public License v3.0 (GPL-3.0-or-later) / BSD-3-Clause components (see upstream LICENSE)
- **Bundled artifact:** `app/libs/libbox.aar` (`arm64-v8a`)
- **Usage:** Primary TUN owner and multi-protocol proxy engine (OT / sing-box).

### 1.2 OpenVPN3 / tim06 Android Wrapper (`io.github.tim06:openvpn:1.1.3-otared3`, `basevpnprotocols:1.1.0-otared3`)
- **Upstream:** https://github.com/OpenVPN/openvpn3 & https://github.com/tim06/Android-VPN-Protocols
- **License:** GNU Affero General Public License v3.0 (**AGPL-3.0**) / Apache-2.0 wrapper
- **Usage:** Isolated `:openvpn` process engine for `.ovpn` profiles.

### 1.3 Aether (`libaether.so`)
- **Upstream:** https://github.com/CluvexStudio/aether
- **License:** GNU Affero General Public License v3.0 only (**AGPL-3.0-only**)
- **Trademark Notice:** "Aether" and its logos are trademarks of CluvexStudio and the Aether project (`TRADEMARK.md`). OtaredVPN is an independent application and does not imply official affiliation or endorsement by CluvexStudio.
- **Bundled artifact:** `app/src/main/jniLibs/arm64-v8a/libaether.so`
- **Usage:** Isolated child-process WARP/MASQUE tunnel core and launcher for Psiphon/Tor transports.

### 1.4 Psiphon Tunnel Core (`libpsiphon-tunnel-core.so` & `psiphon_servers.dat`)
- **Upstream:** https://github.com/Psiphon-Labs/psiphon-tunnel-core
- **License:** GNU General Public License v3.0 (**GPL-3.0**)
- **Bundled artifacts:** `app/src/main/jniLibs/arm64-v8a/libpsiphon-tunnel-core.so`, `app/src/main/assets/psiphon_servers.dat`
- **Usage:** Transport provider launched on demand via Aether (`--psiphon-only`).

---

## 2. JVM / Android Libraries (Apache-2.0 / MIT / EPL)

- **Kotlin Standard Library, `kotlinx-coroutines`, `kotlinx-serialization-json`** — Apache-2.0 (JetBrains s.r.o.)
- **AndroidX (`core-ktx`, `appcompat`, `activity-compose`, `navigation-compose`, `lifecycle-*`, `datastore-preferences`, `compose-*`, `camera-*`)** — Apache-2.0 (The Android Open Source Project)
- **ZXing Core (`com.google.zxing:core:3.5.3`)** — Apache-2.0 (ZXing authors)
- **Android Desugar JDK Libs (`com.android.tools:desugar_jdk_libs:2.1.2`)** — GPL-2.0 with Classpath Exception
- **JUnit 4 (`junit:junit:4.13.2`)** — Eclipse Public License 1.0 (test-only)
- **Robolectric (`org.robolectric:robolectric:4.14.1`)** — MIT (test-only)

---

## 3. Corresponding Source & Distribution Compliance

Because OtaredVPN bundles copyleft components (**GPL-3.0** and **AGPL-3.0-only** — specifically `libbox.aar`, `libaether.so`, `libpsiphon-tunnel-core.so`, and OpenVPN3), any public or third-party distribution of the APK must comply with GPL-3.0 / AGPL-3.0 Section 6 (providing corresponding source code or a written offer for corresponding source code, retaining all copyright/license notices, and clearly stating modifications).

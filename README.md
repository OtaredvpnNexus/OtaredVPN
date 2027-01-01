# âک‰ OtaredVPN â€” v2.2.4

**English** | [ظپط§ط±ط³غŒ (Persian)](README.fa.md)

<p align="center">
  <a href="assets/banners/otaredvpn-v2.2.4-8k-showcase.jpg">
    <img src="assets/banners/hero-banner.png" alt="OtaredVPN v2.2.4 â€” Windows, Android, macOS, iOS & Linux" width="100%" />
  </a>
</p>

<h3 align="center">
  Four Proven Engines آ· Offline AI Connection Doctor آ· Zero-Leak Trade Mode آ· 120 FPS Fluid UI
</h3>

<p align="center">
  <a href="https://github.com/OtaredvpnNexus/OtaredVPN/releases/tag/v2.2.4">
    <b>Download OtaredVPN v2.2.4</b>
  </a>
  &nbsp;آ·&nbsp;
  <a href="assets/banners/otaredvpn-v2.2.4-8k-showcase.jpg">8K UHD Showcase (7680أ—4320)</a>
  &nbsp;آ·&nbsp;
  <a href="https://t.me/otaredvpn">Official Telegram</a>
</p>

---

## Free Offline License Key

Click the **Copy** icon on the right side of the box below, then paste it into **OtaredVPN** (Mobile or Desktop) to unlock the app 100% free and offline:

```text
OTA://X9K7M2Q8V6N4P3Z1A5C0D8F2B7L9W4R6
```

> Verified completely offline (`SHA-256` constant-time validation stored in `AndroidKeyStore` / `Windows DPAPI`). Zero telemetry, zero tracking, zero ads.

---

## Official Downloads (`v2.2.4`)

| Platform | Official Package | Requirements |
|---|---|---|
| **Windows** | [`OtaredVPN-v2.2.4-Windows-x64-Setup.exe`](https://github.com/OtaredvpnNexus/OtaredVPN/releases/download/v2.2.4/OtaredVPN-v2.2.4-Windows-x64-Setup.exe) | Windows 10 / 11 (x64 Installer) |
| **Android** | [`OtaredVPN-v2.2.4-Android-arm64.apk`](https://github.com/OtaredvpnNexus/OtaredVPN/releases/download/v2.2.4/OtaredVPN-v2.2.4-Android-arm64.apk) | Android 7.0+ (`arm64-v8a` آ· Signed) |
| **macOS (Apple Silicon)** | [`OtaredVPN-v2.2.4-macOS-AppleSilicon.zip`](https://github.com/OtaredvpnNexus/OtaredVPN/releases/download/v2.2.4/OtaredVPN-v2.2.4-macOS-AppleSilicon.zip) | macOS 13+ (M1 / M2 / M3 / M4) |
| **macOS (Intel)** | [`OtaredVPN-v2.2.4-macOS-Intel.zip`](https://github.com/OtaredvpnNexus/OtaredVPN/releases/download/v2.2.4/OtaredVPN-v2.2.4-macOS-Intel.zip) | macOS 13+ (x86_64) |
| **Linux** | [`OtaredVPN-v2.2.4-Linux-x64.zip`](https://github.com/OtaredvpnNexus/OtaredVPN/releases/download/v2.2.4/OtaredVPN-v2.2.4-Linux-x64.zip) | Ubuntu / Debian / Fedora (x64) |
| **Checksums** | [`SHA256SUMS.txt`](https://github.com/OtaredvpnNexus/OtaredVPN/releases/download/v2.2.4/SHA256SUMS.txt) | SHA-256 verification for all files |

---

## Multi-Engine Architecture (`v2.2.4`)

<p align="center">
  <img src="assets/posters/concept-multi-engine-architecture.png" alt="OtaredVPN v2.2.4 Multi-Engine Architecture" width="100%" />
</p>

Unlike single-core clients that break on modern transports or heavily filtered networks, **OtaredVPN** orchestrates **four isolated, up-to-date engines** under one unified `ConnectionCoordinator`. In **Auto** mode it automatically picks the best engine for your protocol; in **Expert** mode you have full manual control:

| Engine | Exact Version in `v2.2.4` | Protocols & Role |
|---|---|---|
| **`sing-box`** | **`1.14.11`** (Desktop) آ· **`1.14.x`** (`libbox` Android) | Primary high-speed core for **VLESS REALITY**, **VMess**, **Trojan**, **Shadowsocks 2022**, **Hysteria2**, **TUIC**, **AnyTLS**, **SOCKS5**, **HTTP**, and direct local routing (`.ir`). |
| **`Xray-core`** | **`26.12.22`** (`xray.exe` & `libxray.so`) | Native **VLESS XHTTP / SplitHTTP** (preserving `extra` & `x_padding_bytes`), **REALITY**, **Vision**, and Zero-Leak DoH routed through the proxy tunnel. |
| **`WireGuard`** | **`wireguard-go`** (Dedicated `sing-box` Endpoint) | Dedicated WireGuard tab for `.conf` and `wg://` links with automatic `PersistentKeepalive`, instant connect, and live upload/download telemetry. |
| **`OpenVPN`** | **`2.7.10`** (`WinTun` on Windows) آ· **OpenVPN3** (Isolated `:openvpn` on Android) | Dedicated `.ovpn` engine (UDP/TCP, `tls-crypt`, `tls-auth`) hardened with `--script-security 0` and strict directive blocking. |

---

## Bring-Your-Own-Config + Offline AI Connection Doctor

<p align="center">
  <img src="assets/posters/concept-byoc-doctor-ai.png" alt="OtaredVPN Bring-Your-Own-Config, AI Connection Doctor & Trade Mode Pro" width="100%" />
</p>

**OtaredVPN sells no servers and routes nothing through middlemen.** Import your own links, files, QR codes, or subscriptions (`vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, `tuic://`, `anytls://`, WireGuard `.conf`, OpenVPN `.ovpn`, JSON, Clash YAML) and stay 100% in control.

### Offline AI Connection Doctor â€” One Tap to Diagnose, Repair & Connect
> **"You shouldn't have to understand DNS, TLS handshakes, or core flags just to get online. Tap Connection Doctor and let OtaredVPN fix it for you."**

- **6-Layer Deep Offline Inspection (Zero Cloud Dependency):** Automatically tests **DNS resolution**, **TCP port reachability**, **TLS / REALITY handshake**, **device clock skew**, **subscription expiry / remaining quota**, **external VPN conflicts**, and **protocol-to-core compatibility** â€” completely offline on your device without leaking a single byte.
- **Plain-Language Diagnosis (English & Persian):** Translates cryptic network errors (`TCP RST`, `i/o timeout`, `AUTH_FAILED`, `WireGuard not ready`, `plaintext VLESS`) into clear, human-readable explanations.
- **One-Tap Auto-Repair & Smart Connect:** Recommends and applies the exact fix with one click â€” switching cores automatically (`Auto` / `sing-box` / `Xray-core`), adjusting fallback settings, testing healthy server nodes, and connecting you cleanly.
- **Config Risk Inspector:** Automatically warns on `allowInsecure`, unencrypted plaintext configs, or suspicious DNS/routing rules before you connect.

### Trade Mode Pro â€” Zero-Leak Protection for Traders
- **Exit IP Lock & Instant Drift Guard:** Locks your verified exit IP and immediately detects any unexpected IP change (`IP Drift`).
- **Sanctioned Country Guard:** Alerts and blocks connection if an exit node resolves to a restricted region before you open Binance, Bybit, OKX, BingX, CoinEx, or prop firms.
- **In-Tunnel Exchange Latency Monitor:** Probes broker endpoints directly through the active VPN tunnel so ISP filtering never triggers false failovers.
- **Persistent Kill Switch:** Locks traffic on a local blackhole (`127.0.0.1:9`) on unexpected drop or IP drift and stays locked even through teardown until you explicitly disarm it.

### Pro Traffic Suite, App Auto-Run & 120 FPS Fluid UI
- **10-Source Global IP Health & Leak Scanner:** Verifies IPv4/IPv6, country, IP health score, risk score, and leak percentage (`0%` leak & `IPv6Leak = False` verified).
- **Real Speed Benchmark & Service Readiness:** Live Cloudflare Download/Upload/Ping/Jitter benchmark plus real accessibility tests for **AI Services** (Gemini, ChatGPT, Claude, Perplexity, Grok), **Exchanges**, and **Social Media**.
- **App Auto-Run:** Automatically connects VPN when you launch selected apps (all apps are **OFF by default** on first install for zero idle CPU/battery impact).
- **120 FPS Fluid Experience:** Unlocked **120 FPS** animations across Windows WPF and adaptive **90Hz / 120Hz / 144Hz** support on Android, with `~34 MB` core RAM and `0.00%` idle CPU.

---

## Real App Screenshots (Desktop & Android)

### Windows Desktop (`Simple` & `Expert` Modes آ· Warm Ivory & Obsidian Dark)
<p align="center">
  <img src="assets/screenshots/real-windows-desktop.png" alt="OtaredVPN Real Windows Desktop Interface" width="100%" />
</p>

### Android â€” Isolated Multi-Engine Management (`sing-box` آ· `Xray` آ· `WireGuard` آ· `OpenVPN`)
<p align="center">
  <img src="assets/screenshots/real-engines-showcase.png" alt="OtaredVPN Android Multi-Engine Management" width="100%" />
</p>

### Android â€” Trade Mode Pro (Zero-Leak Protection)
<p align="center">
  <img src="assets/screenshots/real-trade-mode-showcase.png" alt="OtaredVPN Android Trade Mode Pro" width="100%" />
</p>

### Android â€” Live Traffic, Speed Test & Network Settings
<p align="center">
  <img src="assets/screenshots/real-traffic-settings-showcase.png" alt="OtaredVPN Android Traffic and Settings" width="100%" />
</p>

### Android â€” Bilingual Support (EN / FA), Redacted Logs & Themes
<p align="center">
  <img src="assets/screenshots/real-support-about-showcase.png" alt="OtaredVPN Android Support and Theme Settings" width="100%" />
</p>

---

## What's New & Fixed in `v2.2.4`

- **New National Net (نت ملی) Emergency Tab (All Platforms):** Dedicated standby emergency tab added across Android, Windows, iOS, macOS, and Linux — kept closed in standby until activated during national blackouts.

- **P0 Security Fix (Windows OpenVPN):** Blocked 20 dangerous script/plugin `.ovpn` directives and enforced `--script-security 0`.
- **Trade Mode Kill Switch Fix:** Kill Switch blackhole (`127.0.0.1:9`) is now preserved after `DisconnectAsync()` teardown.
- **Xray Zero-Leak DNS Fix:** Routed remote DoH (`https://1.1.1.1/dns-query`) through the proxy outbound instead of local ISP bypass.
- **Pre-Trade Audit Proxy Routing:** Exchange latency checks in Pre-Trade Audit now route strictly through the active VPN proxy.
- **Zero Known Dependency CVEs:** Upgraded `YamlDotNet` to `18.1.2` (`0` vulnerable packages).
- **Privacy & Vault Hardening:** Added public server IPv4 masking to `SupportRedactor` and random `0600` master keys on Linux/macOS.
- **XHTTP Compatibility & 120 FPS:** Preserved VLESS XHTTP `extra` & `x_padding_bytes`, fixed `AppAutoRunMonitor` concurrency, and unlocked **120 FPS** animations on Windows Desktop.

---

## Support & Third-Party Licenses
- **Telegram Channel:** [@otaredvpn](https://t.me/otaredvpn) آ· **Support:** [@Otaredwp](https://t.me/Otaredwp)
- **Third-Party Engine License Notices (`sing-box`, `Xray-core`, `OpenVPN`, `Wintun`):** [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)



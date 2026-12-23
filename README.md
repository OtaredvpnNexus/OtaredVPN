# OtaredVPN — Advanced Android VPN Client

**English** | [فارسی (Persian)](README.fa.md)

<p align="center">
  <img src="assets/banners/hero-banner.png" alt="OtaredVPN Banner" width="100%" />
</p>

<p align="center">
  <img src="assets/logo/otaredvpn-logo.png" alt="OtaredVPN Logo" width="84" />
</p>

A modern Android VPN application focused on performance, reliability, and multi-engine connectivity.

Built with **Kotlin**, **Jetpack Compose**, and isolated engine lifecycles (`sing-box`, `OpenVPN`, `WireGuard`).

> **Note:** Version **`2.2.0` (`versionCode = 160`)** is preserved as the current release line (newer than `1.0.0`). Nothing is published automatically.

---

## Teaser Preview

<p align="center">
  <a href="assets/banners/otaredvpn-teaser.mp4">
    <img src="assets/banners/otaredvpn-teaser.gif" alt="OtaredVPN Teaser" width="85%" />
  </a>
  <br />
  <sub>Click preview to open full-resolution H.264 teaser video (<code>assets/banners/otaredvpn-teaser.mp4</code>)</sub>
</p>

---

## Visual Overview (Real App Screenshots)

### Multi-Engine Core & Coordinator
<p align="center">
  <img src="assets/screenshots/real-engines-showcase.png" alt="OtaredVPN Engine Management" width="100%" />
</p>

### Trade Mode Pro (Zero-Leak Protection)
<p align="center">
  <img src="assets/screenshots/real-trade-mode-showcase.png" alt="OtaredVPN Trade Mode Pro" width="100%" />
</p>

### Live Traffic, Speed Test & Network Settings
<p align="center">
  <img src="assets/screenshots/real-traffic-settings-showcase.png" alt="OtaredVPN Traffic and Settings" width="100%" />
</p>

### Support, Bilingual UI (EN / FA) & About
<p align="center">
  <img src="assets/screenshots/real-support-about-showcase.png" alt="OtaredVPN Support and Theme Settings" width="100%" />
</p>

### Multi-Engine Architecture Diagram
<p align="center">
  <img src="assets/posters/engine-architecture.png" alt="OtaredVPN Engine Architecture" width="100%" />
</p>

---

## Features

- **Multi-Engine Architecture** — Isolated lifecycles for `sing-box` (libbox 1.14.x), `OpenVPN` (OpenVPN3 `:openvpn` process), and `WireGuard` (`sing-box` endpoint).
- **Broad Configuration Import** — Share links (`vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, `hysteria://`, `tuic://`, `socks://`, `http://`, `wireguard://`, `wg://`), `wg-quick` `.conf`, `.ovpn` files, Xray JSON, `sing-box` JSON, Clash/Meta YAML, subscriptions (base64/plain/gzip/JSON/YAML), QR camera/gallery, clipboard, and share intents.
- **Plaintext VLESS/Trojan Toggle** — Enabled by default on fresh installs with a clear transport-encryption security warning; can be manually disabled in **Engine Management → Advanced Engine Options**.
- **Intelligent VPN Conflict Detection** — Detects active external `TRANSPORT_VPN` services (without guessing the external app's name) and internal engine conflicts with clear notifications and in-app feedback.
- **High-Refresh-Rate Support** — Adaptive native refresh-rate selection supporting **60Hz / 90Hz / 120Hz / 144Hz** displays while respecting Power Saver and Android thermal pressure.
- **Smooth Connection Feedback** — Animated circular connecting arc around the hero Connect button, immediate cancellation during connect, and actionable localized error cards.
- **Bilingual UI (EN / FA)** — Full English & Persian (RTL) interface with Light, Dark, and System themes (720+ verified string pairs).
- **12-Topic Redacted Support System** — Structured diagnostic message builder with strict secret masking (`SupportRedactor`).
- **Privacy & Security** — Encrypted storage (`AndroidKeyStore` AES-GCM), no plaintext credential logging, strict TLS certificate validation, and explicit security warnings.

---

## Supported Engines

| Engine | Role | Status (`v2.2.0`) |
|---|---|---|
| **sing-box** (`libbox.aar`, `libbox.so`) | Primary proxy & TUN core (VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, SOCKS, HTTP, AnyTLS) | **Active** |
| **OpenVPN** (`openvpn:1.1.3-otared3`, `libovpn3.so`) | Isolated `:openvpn` process for `.ovpn` profiles | **Active** |
| **WireGuard** (`wireguard-go` via `sing-box` endpoint) | Dedicated WireGuard tab (`wg-quick` & `wg://` / `wireguard://`) | **Active** |
| Aether / Psiphon / Tor (Arti) / v2fly | Future engines (no binaries bundled in `v2.2.0`) | **Coming Soon** |

---

## Supported Protocols & Transports

| Protocol | Transports / Features | Engine |
|---|---|---|
| VLESS | TCP, WebSocket, gRPC, HTTPUpgrade, TLS, REALITY, Vision (`xtls-rprx-vision`), Flow, SNI, ALPN, Fingerprint, IPv4/IPv6 | `sing-box` |
| VMess | Base64 JSON & URL-style (`vmess://uuid@host:port?...`), TCP, WS, gRPC, HTTPUpgrade, TLS, SNI | `sing-box` |
| Trojan | TCP, TLS, WS, gRPC, SNI, ALPN, Fingerprint | `sing-box` |
| Shadowsocks | SIP002 & Legacy Base64, AEAD & 2022-blake3 ciphers | `sing-box` |
| Hysteria2 / TUIC | TLS, SNI, ALPN, port hopping (`mport`), Salamander obfs, `udp_relay_mode`, `pinSHA256` | `sing-box` |
| WireGuard | `wg-quick` `.conf` & `wg://`/`wireguard://`, IPv4/IPv6, AllowedIPs, PersistentKeepalive, DNS, MTU, `reserved` | `WireGuard` (`sing-box`) |
| OpenVPN | `.ovpn` inline profiles, UDP/TCP, `tls-crypt`/`tls-auth`, CA/cert/key, user/pass, `keepalive`, cipher adaptation | `OpenVPN` |

> **Honest Limitation — `xhttp` Transport:** The bundled `sing-box 1.14` core does **not** support `xhttp` / `splithttp`. OtaredVPN reports this transparently and never silently converts `xhttp` into WebSocket, gRPC, or HTTPUpgrade.

---

## Android Compatibility

- **Minimum SDK:** Android 7.0 (API 24)
- **Target / Compile SDK:** Android 15 (API 35)
- **Tested Hardware Logs:** Xiaomi `2312DRA50G` · Android 16 (API 36)
- **Packaged ABI:** `arm64-v8a`
- **Package Name:** `io.otared.vpn`

---

## Installation

1. Download `OtaredVPN-v2.2.0-release.apk` (or `OtaredVPN-v2.2.0-debug.apk` for testing) from the release package.
2. Verify integrity against `SHA256SUMS.txt`.
3. Install on an `arm64-v8a` Android device (Android 7.0+).
4. Grant VPN permission when prompted (and Notification permission on Android 13+ for status & conflict alerts).
5. Import a profile or subscription, select an engine, and tap **Connect**.

For detailed instructions see [INSTALLATION.md](INSTALLATION.md). Note that `.aab` (Android App Bundle) is intended for store distribution and cannot be sideloaded directly like an APK.

---

## Building from Source

Requirements: **JDK 17+**, **Android SDK (`compileSdk 35`)**.

```bash
./gradlew :core:test :app:testDebugUnitTest
./gradlew :app:assembleDebug
./gradlew :app:assembleRelease
./gradlew :app:bundleRelease
```

Release signing is read strictly from environment variables (`OTARED_KEYSTORE`, `OTARED_KEYSTORE_PASS`, `OTARED_KEY_ALIAS`, `OTARED_KEY_PASS`). No keystore or signing credentials are stored in this repository. See [BUILD.md](BUILD.md).

---

## Documentation

- [Features Overview](docs/features.md)
- [Engines & Architecture](docs/engines.md) · [Architecture](docs/architecture.md)
- [Supported Protocols](docs/protocols.md)
- [Troubleshooting Guide](docs/troubleshooting.md)
- [Installation Guide](INSTALLATION.md) · [Build Guide](BUILD.md)
- [Changelog](CHANGELOG.md) · [Release Notes (`v2.2.0`)](RELEASE_NOTES_v2.2.0.md)
- [Security Policy](SECURITY.md) · [Privacy Policy](PRIVACY.md) · [Support](SUPPORT.md)
- [Contributing](CONTRIBUTING.md) · [Code of Conduct](CODE_OF_CONDUCT.md)

---

## Security & Privacy

- Zero private keys, passwords, UUIDs, tokens, or raw configs are written to outbound logs or support templates.
- Subscription URLs and OpenVPN credentials are encrypted via `AndroidKeyStore` AES-GCM.
- TLS certificate validation is never disabled globally.
- See [SECURITY.md](SECURITY.md) and [PRIVACY.md](PRIVACY.md).

---

## License

The existing repository contains a `LICENSE` file referencing **GPL-3.0**. **Owner confirmation is required** prior to public GitHub publication to confirm license choice and attribution terms.

---

## Free License Activation

OtaredVPN is free to activate. Copy the license key below and paste it inside the app on first launch:

```text
OTA://X9K7M2Q8V6N4P3Z1A5C0D8F2B7L9W4R6
```

**How to activate:**
1. Install and open **OtaredVPN**.
2. On the license screen, tap **Copy** on the code block above (make sure there are no extra spaces).
3. Paste the license key into the input field.
4. Tap **Activate / Verify** — the app unlocks immediately (works offline).

---

## Official Telegram Channel & Support

Join our Telegram channel for updates, consultation, setup help, and community news:

- **Telegram Channel:** [https://t.me/otaredvpn](https://t.me/otaredvpn) (`@otaredvpn`)
- Use the in-app **Support** screen (12 redacted ready-made topics) or see [SUPPORT.md](SUPPORT.md).

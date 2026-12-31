# OtaredVPN — v2.2.3

[فارسی (Persian)](README.md) | **English**

<p align="center">
  <a href="assets/banners/otaredvpn-v2.2.3-8k-showcase.jpg">
    <img src="assets/banners/hero-banner.png" alt="OtaredVPN v2.2.3" width="100%" />
  </a>
</p>

<p align="center">
  <a href="https://github.com/OtaredvpnNexus/OtaredVPN/releases/tag/v2.2.3">
    <b>Download Official OtaredVPN v2.2.3 (Windows · Android · Linux · macOS)</b>
  </a>
  &nbsp;·&nbsp;
  <a href="assets/banners/otaredvpn-v2.2.3-8k-showcase.jpg">View 8K UHD Showcase (7680×4320)</a>
</p>

---

## Official Downloads (`v2.2.3`)

| Platform | Official Package | Requirements |
|---|---|---|
| **Windows** | [`OtaredVPN-v2.2.3-Windows-x64-Setup.exe`](https://github.com/OtaredvpnNexus/OtaredVPN/releases/download/v2.2.3/OtaredVPN-v2.2.3-Windows-x64-Setup.exe) | Windows 10 / 11 (x64) |
| **Android** | [`OtaredVPN-v2.2.3-Android-arm64.apk`](https://github.com/OtaredvpnNexus/OtaredVPN/releases/download/v2.2.3/OtaredVPN-v2.2.3-Android-arm64.apk) | Android 7.0+ (`arm64-v8a`) |
| **macOS (Apple Silicon)** | [`OtaredVPN-v2.2.3-macOS-AppleSilicon.zip`](https://github.com/OtaredvpnNexus/OtaredVPN/releases/download/v2.2.3/OtaredVPN-v2.2.3-macOS-AppleSilicon.zip) | macOS 13+ (Apple Silicon) |
| **macOS (Intel)** | [`OtaredVPN-v2.2.3-macOS-Intel.zip`](https://github.com/OtaredvpnNexus/OtaredVPN/releases/download/v2.2.3/OtaredVPN-v2.2.3-macOS-Intel.zip) | macOS 13+ (x86_64) |
| **Linux** | [`OtaredVPN-v2.2.3-Linux-x64.zip`](https://github.com/OtaredvpnNexus/OtaredVPN/releases/download/v2.2.3/OtaredVPN-v2.2.3-Linux-x64.zip) | Linux x64 |
| **Checksums** | [`SHA256SUMS.txt`](https://github.com/OtaredvpnNexus/OtaredVPN/releases/download/v2.2.3/SHA256SUMS.txt) | SHA-256 verification |

---

## Highlights & Bug Fixes in `v2.2.3`

- **Multi-Engine Core:** `sing-box 1.14.11`, `Xray-core 26.12.22`, `WireGuard`, and `OpenVPN 2.7.10` with automatic & manual core selection.
- **120 FPS Fluid Animations:** Unlocked 120 FPS animation cadence across Windows WPF and adaptive 120Hz/144Hz support on Android.
- **Trade Mode Pro:** Exit IP Lock, Sanctioned Country Guard, in-tunnel Exchange Latency Monitor, and persistent Kill Switch that survives teardown.
- **Pro Traffic & Diagnostics:** 10-source global IP health/leak scanner, Cloudflare speed benchmark, AI/Broker/Social readiness probes, and Offline Connection Doctor.
- **Security Hardening (`v2.2.3`):**
  - Blocked arbitrary OpenVPN script/plugin directives (`--script-security 0`).
  - Eliminated local DoH DNS leak in Xray outbound (`https://` via proxy).
  - Upgraded `YamlDotNet` to `18.1.2` (0 known NuGet vulnerabilities).
  - Added public server IPv4 redaction to `SupportRedactor` and random `0600` vault keys on Linux/macOS.
  - Preserved VLESS XHTTP `extra` JSON and `x_padding_bytes`.

Third-party engine license notices: [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)

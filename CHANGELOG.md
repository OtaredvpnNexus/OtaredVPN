# Changelog

All notable changes to **OtaredVPN** are documented in this file.

## [2.2.0] — Code 160

### Added
- **VPN Conflict Detection (`VpnConflictDetector`)** — Detects active external `TRANSPORT_VPN` connections without guessing the external app's name, and detects internal engine conflicts (`OpenVPN` ↔ `WireGuard` ↔ `sing-box`) with localized notifications and in-app feedback.
- **Connecting Circular Arc Animation** — Smooth draw-time arc indicator around the Home Connect button strictly during active connection attempts; stops immediately on success, failure, or timeout and respects Reduce Motion.
- **144Hz Display Support** — Upgraded `DisplayRefreshRateHelper` to select native **144Hz / 120Hz / 90Hz** modes matching display resolution while stepping down cleanly on 60Hz panels, Power Saver, or thermal pressure.
- **10-Second Scheduled Disconnect Warning Policy** — `DisconnectWarningPolicy` + notification helper strictly for genuinely predictable deadlines (zero artificial disconnect timers).
- **12-Topic Redacted Support System** — Structured EN/FA message builder covering 12 support topics with strict `SupportRedactor.maskSupportMessage()` scrubbing.
- **Clash YAML & sing-box JSON Import Wiring** — Connected `ClashYamlParser` and `JsonConfigParser` into `ConfigSniffer`, `SmartImport`, `EngineContract`, `ServersScreen`, and `SubscriptionParser`.
- **Complete GitHub Release Documentation & CI** — Added `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `PRIVACY.md`, `SUPPORT.md`, `INSTALLATION.md`, `BUILD.md`, `docs/`, `.github/workflows/android-ci.yml`, and issue/PR templates.

### Changed
- **Plaintext VLESS/Trojan Default ON** — `SettingsRepository.allowPlaintextVlessTrojan` and `TlsSettingsValidator.validate()` now default to `true` on fresh installs, backed by reactive Compose state, synchronized immediately between UI and runtime validation, with a clear security warning.
- **Production 3-Active-Cores Policy** — Only `sing-box`, `OpenVPN`, and `WireGuard` are active and bundled. Future cores (`Aether`, `Psiphon`, `Tor / Arti`, `v2fly`) appear dimmed as **Coming Soon / به‌زودی** with zero process execution and no bundled binaries.
- **Release Package Size Reduction** — Removing unbundled non-production binaries reduced Release APK from `49.59 MB` to **`~31.17 MB`** (`~-18.4 MB`) and Release AAB from `52.84 MB` to **`~34.26 MB`**.

### Fixed
- **OpenVPN Auto-Disconnect & Reconnect Storm** — Prevented `maybeReconnectAfterDrop()` after non-retryable failures (`AUTH_FAILED`, `CONCURRENT_SESSION`, `CERT_VERIFY_FAIL`), properly reaped `:openvpn` zombies, preserved `keepalive` in `Ovpn3Minimal`, and restricted `t+2.5s` binder rebind to blind startups (`firstCoreEventAt == 0L`).
- **VMess URL-Style Parsing** — Fixed `vmess://uuid@host:port?encryption=auto` collision with VLESS parsing.
- **WireGuard URI Parsing** — Added case-insensitive query matching, base64 `reserved` decoding, `keepalive`, `dns`, and IPv6 bracket preservation.
- **XHTTP Marking in VMess/sing-box JSON** — Consistently flags `xhttp` as unsupported by `sing-box 1.14` without silent mutation.

### Security
- Enhanced `SupportRedactor` to scrub PEM blocks, raw VPN share links, subscription URLs, Bearer/Basic tokens, UUIDs, private keys, passwords, and raw IPv4 addresses.
- Preserved strict TLS certificate validation across all protocols.

### Known Issues
- `xhttp` / `splithttp` transport is not supported by the bundled `sing-box 1.14` core (honestly reported; never silently converted).
- On-device verification on physical hardware (Wi-Fi/Mobile Data handover, 144Hz/120Hz frame pacing, battery/thermal endurance) requires an attached Android device.

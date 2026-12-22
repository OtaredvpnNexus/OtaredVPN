# OtaredVPN v2.2.0 (Code 160) — Release Notes

- **Version Name:** `2.2.0` (preserved; newer than `1.0.0`)
- **Version Code:** `160`
- **Package Name:** `io.otared.vpn`
- **Supported Android:** Android 7.0 (API 24) – Android 16 (API 36)
- **ABI:** `arm64-v8a`

## Highlights

1. **Plaintext VLESS / Trojan Default ON** — Enabled by default on clean installs with reactive synchronization between UI, `SettingsRepository`, and `TlsSettingsValidator`, plus an explicit transport-encryption security warning and manual disable option.
2. **VPN Conflict Detection** — Detects active external `TRANSPORT_VPN` services (without guessing the external app's name) and internal engine conflicts with clear alerts.
3. **144Hz / 120Hz / 90Hz / 60Hz Display Support** — Adaptive native refresh-rate selection with Power Saver & thermal-pressure safeguards.
4. **Smooth Connecting Arc Indicator** — Responsive draw-time circular animation around the Connect button while connecting; stops immediately on success, failure, or timeout.
5. **Production 3-Active-Cores Policy** — Only `sing-box`, `OpenVPN`, and `WireGuard` are active and bundled (`Aether`, `Psiphon`, `Tor / Arti`, `v2fly` are dimmed as *Coming Soon* with zero binaries packaged).
6. **OpenVPN Stability & Auto-Disconnect Fix** — Eliminated `AUTH_FAILED` / `CERT_VERIFY_FAIL` reconnect storms, ensured `:openvpn` zombie reaping, preserved `keepalive` in `Ovpn3Minimal`, and added an honest 10-second scheduled disconnect warning policy.
7. **Broader Multi-Client Config Import** — Hardened VLESS, VMess URL-style, Trojan, Shadowsocks, WireGuard (`wg-quick` & `wg://`/`wireguard://`), OpenVPN, Xray JSON, `sing-box` JSON, Clash YAML, and Subscription parsers.
8. **12-Topic Redacted Support System** — Structured EN/FA support templates with strict secret masking.

## Known Limitations

- `xhttp` / `splithttp` is not supported by the bundled `sing-box 1.14` core (reported honestly; never silently converted).
- Hardware-level tests (Wi-Fi ↔ Mobile Data handover, real 144Hz/120Hz frame pacing, battery & thermal endurance) require physical Android hardware verification.
- Release APK is unsigned until signed with the project owner's private keystore.

## Artifacts & Integrity

See `SHA256SUMS.txt` for SHA-256 verification checksums of:
- `OtaredVPN-v2.2.0-release.apk`
- `OtaredVPN-v2.2.0-release.aab`
- `OtaredVPN-v2.2.0-source.zip`

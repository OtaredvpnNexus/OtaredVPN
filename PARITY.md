# OtaredVPN — Android → Windows Feature Parity Specification (`PARITY.md`)

> **Status Legend:** Every row starts as `UNTESTED`. A row may be marked `PASS` **only** after a real execution on Windows with a real configuration (verified traffic flow, public IP change, no DNS leak, clean disconnect & route/proxy restoration). Otherwise it remains `UNTESTED` or `FAIL` with logs.

---

## 1. Visual Identity, Color Harmony & Typography (Highest Priority)

Source: `app/src/main/kotlin/io/otared/vpn/ui/Theme.kt`, `app/src/main/res/font/vazirmatn_*.ttf`

| Element | Android Token / Spec | Windows (WinUI 3) Equivalent | Status |
|---|---|---|---|
| **Theme Modes** | `system` / `dark` / `light` (instant apply, no restart) | WinUI 3 `ElementTheme.Default / Dark / Light` + `ResourceDictionary` ThemeDictionaries (instant switch, no restart) | `UNTESTED` |
| **Light Palette** | Paper `#FFFFFF`, PaperDim `#F6F6F3`, Mist `#ECECE7`, BorderLight `#E1E1DB`, Ink `#151513`, InkSoft `#53534E`, InkFaint `#888881`, Accent `#23221F`, Champagne Gold `#B59352`, Live `#1E8E5A`, Warning `#D97706`, Danger `#C94A42` | Exact hex `Color` & `SolidColorBrush` tokens in `Themes/OtaredTokens.xaml` (`Light` dictionary) | `UNTESTED` |
| **Dark Palette** | NightBg `#0E0F11`, NightSurface `#16181C`, NightSurfaceHi `#202329`, NightBorder `#2B2F37`, NightInk `#F0F0ED`, NightInkSoft `#9C9DA3`, NightInkFaint `#6B6E75`, NightAccentGold `#D4B578`, NightLive `#34D399`, WarningDark `#FBBF24`, DangerDark `#F87171` | Exact hex `Color` & `SolidColorBrush` tokens in `Themes/OtaredTokens.xaml` (`Dark` dictionary) + optional subtle Mica/DesktopAcrylic tint | `UNTESTED` |
| **Typography** | `Vazirmatn` (Thin → Bold), Wordmark ExtraLight `21/34sp`, Display Light `25sp`, Title Medium `17sp`, Body Regular `15sp`, Label Medium `12sp`, Mono Light `13sp` | Bundled `Vazirmatn` TTF fonts in `Assets/Fonts/` with WinUI `TypeRamp` styles; tabular numerals for live speeds/timers | `UNTESTED` |
| **Localization & RTL** | `System`, `English` (`en`), `فارسی` (`fa`) with live LTR/RTL flip | `FlowDirection` (`LeftToRight` / `RightToLeft`) + `.resw` string tables (`en-US`, `fa-IR`), instant switch | `UNTESTED` |
| **Motion & Reduced Motion** | `Disable All Animations` switch + OS `ANIMATOR_DURATION_SCALE == 0` gate; 150–300 ms transitions; zero idle shimmer | WinUI `UISettings.AnimationsEnabled` + in-app `Disable All Animations` switch; 150–300 ms eased transitions; smooth hero connecting arc | `UNTESTED` |
| **Audio Feedback (Windows Addition)** | Silent on Android | 5 short, quiet, luxury-minimal WAV cues (Disconnected, Connecting, Connected, Reconnecting, Error) — zero hover sounds, mute toggle persisted | `UNTESTED` |
| **Desktop Layout** | 4-tab Bottom `NavigationBar` | Left `NavigationView` rail (collapsible on narrow widths), custom Windows 11 title bar with brand wordmark, DPI scaling (100%–250%), full keyboard navigation (`Tab`, `Ctrl+K`, `Ctrl+Space` connect) | `UNTESTED` |

---

## 2. VPN Engines & Protocols

Source: `core/src/main/kotlin/io/otared/core/model/ConfigType.kt`, `core/src/main/kotlin/io/otared/core/engine/*`, `app/src/main/kotlin/io/otared/vpn/engine/*`

| Engine / Protocol | Android Source | Windows Binary / Engine | Notes & Compatibility | Status |
|---|---|---|---|---|
| **sing-box (Primary Core)** | `OtaredVpnService.kt`, `SingBoxConfigBuilder.kt` (`libbox 1.14.4`) | Official `sing-box.exe` (`v1.14.x`, Windows `amd64`, SHA-256 verified, GPL-3.0 notice preserved) + `wintun.dll` | Supports VLESS, VMess, Trojan, Shadowsocks (SIP002/Legacy/2022-blake3), Hysteria2 (incl. port hopping), TUIC, AnyTLS, Hysteria1, SOCKS4/5, HTTP, Snell, SSH, Naive | `UNTESTED` |
| **Xray-core (Windows Active)** | `XrayJsonParser.kt` (Android v2.2.0 migrated Xray out; `xhttp` rejected in `sing-box`) | Official `xray.exe` (Windows `amd64`, SHA-256 verified, MPL-2.0) | Enables native **`xhttp` / `splithttp`** + Xray JSON configs on Windows without violating the `sing-box` honest-transport rule (`sing-box` still never silently converts `xhttp`) | `UNTESTED` |
| **WireGuard** | `WireGuardEngine.kt`, `WireguardConfParser.kt`, `WgCrypto.kt`, `WgHandshakeProbe.kt` | Official `sing-box` WireGuard endpoint (100% parity with Android `core-mode`) **and** optional native `wireguard-nt` / `wireguard.exe` tunnel service | Supports `wg-quick` `.conf` & `wg://` / `wireguard://`, IPv4/IPv6, AllowedIPs, PersistentKeepalive, DNS, MTU, `reserved`. AmneziaWG params rejected honestly (never silently degraded). | `UNTESTED` |
| **OpenVPN** | `OpenVpnEngine.kt`, `OpenVpnConfParser.kt`, `OpenVpn3Compat.kt`, `OvpnExitWitness.kt` | Official `openvpn.exe` (`2.6.x` Windows `amd64` with `wintun.dll`, SHA-256 verified, GPL-2.0) running as isolated child process managed by `OtaredVpn.Service` | Inline `.ovpn` (UDP/TCP, `tls-crypt`/`tls-auth`, CA/cert/key, user/pass, `keepalive`, cipher compat), `<1s` clean disconnect, `AUTH_FAILED` & concurrent-session detection, bounded log ring (512 lines) | `UNTESTED` |
| **Upcoming Engines** | `EngineManagementScreen.kt` (Aether, Psiphon, Tor/Arti, v2fly) | Same dimmed "Coming Soon / به‌زودی" section with zero bundled binaries | Preserves UI parity honestly | `UNTESTED` |
| **TUN Mode & System Proxy** | Android `VpnService` TUN | **TUN Mode (Full VPN):** Privileged Windows Service (`OtaredVpn.Service`) + WinTun adapter (UI stays unelevated, communicates via ACL-protected Named Pipe). **System Proxy Mode (Unelevated fallback):** `WinINet` / HKCU proxy + loopback SOCKS/HTTP with guaranteed restore on disconnect/crash/reboot. | Crash/reboot recovery service restores proxy, DNS, and routes automatically | `UNTESTED` |
| **Single-TUN Arbitration & Conflict Detection** | `ConnectionCoordinator.kt`, `VpnConflictDetector.kt`, `EngineErrorCategory.kt` | `ConnectionCoordinator` mutex + `transitionSeq`, Windows adapter check for external VPNs (10s own-teardown grace window), all 11 `EngineErrorCategory` classifications (`USER_CANCELLED` never poisons ERROR state) | Exact state machine parity | `UNTESTED` |

---

## 3. Screens & User Flows

| Screen | Android Source | Key Features Audited | Windows Equivalent | Status |
|---|---|---|---|---|
| **License Activation Gate** | `LicenseGate.kt`, `LicenseScreen.kt` | Exact-match offline key check (`SHA-256("otared-license-v3:" + key)`, constant-time, no plaintext key in binary/source), green-check 1.9s animation, persisted encrypted unlock | WinUI `LicenseView` with identical constant-time SHA-256 domain-separated check + DPAPI storage | `UNTESTED` |
| **Safe Mode / Crash Recovery** | `SafeModeScreen.kt`, `BootGuard.kt`, `CrashGuard.kt` | Detects repeated startup crashes; offers "Launch Normal" or "Factory Reset" + crash report sharing | Startup boot-lock sentinel + `SafeModeView` + crash dump log viewer | `UNTESTED` |
| **Home (Connection Hero)** | `HomeScreen.kt` | Brand wordmark, 5-state status indicator (Disconnected / Connecting / Connected / Reconnecting / Error), active engine pill, real TCP ping chip, actionable error banner, circular Hero Connect button + connecting arc animation, selected server card, live session timer & up/down speed | Desktop Hero Dashboard with generous negative space, Hero Connect ring, quick server selector, live throughput & ping, state-synchronized WAV feedback | `UNTESTED` |
| **Servers & Subscriptions** | `ServersScreen.kt`, `ProfileRepository.kt`, `SubscriptionManager.kt`, `SubscriptionFetcher.kt`, `SmartImport.kt` | Search, Favorites filter, Sort (`Name` / `Latency` / `Added`), parallel bounded TCP latency test (live re-sort), Add Link, Clipboard import, File import, QR import, Subscription add/update/delete + auto-update (12h), Edit/Rename/Delete profile | Desktop Master-Detail `ServersPage` with instant search (`Ctrl+F`), sort/filter bar, parallel TCP probe, subscription manager panel, drag-and-drop file import, QR from image file/clipboard/screen snip (webcam optional) | `UNTESTED` |
| **OpenVPN Tab** | `OpenVpnScreen.kt`, `OvpnRepository.kt`, `OvpnCredentialsStore.kt` | Independent `.ovpn` list, self-contained validation (rejects external file refs), file/URL/clipboard import, username/password prompt & DPAPI credential storage, reset creds, live connected stats (RX/TX/duration), concurrent session error localization | Dedicated `OpenVpnPage` with DPAPI credential vault, `.ovpn` drag-drop/file/URL import, live stats card | `UNTESTED` |
| **WireGuard Tab** | `WireGuardScreen.kt`, `WgTunnelRepository.kt` | Independent WG tunnel list, manual config editor dialog, `.conf` file / QR image / URL / clipboard import, edit/delete tunnel, live stats (RX/TX/duration/last handshake), AmneziaWG honest rejection | Dedicated `WireGuardPage` with manual editor, `.conf`/image-QR/URL import, live handshake & stats card | `UNTESTED` |
| **Traffic Analysis & Leak Test** | `TrafficScreen.kt`, `LiveQualityMonitor.kt`, `TrafficAnalyzer.kt` | Live TCP Ping / Jitter / Packet Loss (active only while visible or Trade Mode ON), real-time 60s Download/Upload graph, Public IPv4/IPv6 + Country + ISP probe, IPv6 leak verdict, DNS leak check, session consumption | Desktop `TrafficPage` with live 60s canvas/vector throughput graph, real IPv4/IPv6/ISP/DNS leak probes, live quality metrics | `UNTESTED` |
| **Engine Management** | `EngineManagementScreen.kt`, `EngineManager` | Active engines list (toggle enable/disable, set default proxy core, view engine logs, reset engine settings), Upcoming engines ("Coming Soon"), `Allow plaintext VLESS / Trojan` toggle (default `true` with warning dialog) | `EngineManagementPage` with per-engine enable/disable, default proxy core (`sing-box` / `Xray-core`), live per-engine log viewer, plaintext VLESS/Trojan guard | `UNTESTED` |
| **Trade Mode Pro** | `TradeModeScreen.kt`, `TradeModeRepository.kt`, `TradeModeEngine.kt`, `TradingMonitors.kt`, `KillSwitchManager.kt`, `RiskScoreEngine.kt` | Master enable toggle, live status dot (OFF / ARMED / CONNECTING / ACTIVE), Protection Mode (`standard` / `strict_ip` / `maximum`), Health Interval (15–120s), Broker Endpoint monitor, Stall threshold, Failover & threshold, Smart Failback & primary anchor, Kill Switch (Windows Firewall WFP rules when armed), IP Lock & Approved Exit IP (`alert` / `recover` / `blackhole`), DNS Guard, IPv6 Protect, MTU Optimizer, Clock Guard, Session Quota MB, Handover Guard, Audit Gate, Timeline & Recorder | Full `TradeModePage` + background `TradeModeEngine` in C#; Kill Switch enforced via Windows Filtering Platform (WFP) / `netsh advfirewall` inside `OtaredVpn.Service` (cleaned up on disarm/exit) | `UNTESTED` |
| **Support Center** | `SupportScreen.kt`, `SupportMessages.kt`, `SupportRedactor.kt`, `UserIdManager.kt` | 12 structured support topics, stable anonymous User ID, strict redaction (never includes keys, passwords, UUIDs, tokens, raw links, personal IPs), copy to clipboard + open `https://t.me/Otaredwp` (never auto-sends) | `SupportPage` with all 12 topics, Windows OS/build metadata line, identical redactor, Copy + Open Telegram link | `UNTESTED` |
| **Settings & Diagnostics** | `SettingsScreen.kt`, `SettingsRepository.kt`, `DebugCenter.kt`, `ConnectionHistory.kt`, `UpdateChecker.kt`, `FactoryReset.kt` | Full settings below + JSON Backup Export/Import, Import Diagnostics copy/export/validate/clear, Staged Connection Diagnostics runner (with cancel, copy, share), Connection History modal, NetIntel reset, Crash log share, Update Checker, Licenses & About | Desktop `SettingsPage` organized in clean WinUI `SettingsExpander` / cards with all settings & diagnostics tools | `UNTESTED` |

---

## 4. Import Methods Parity

Source: `SmartImport.kt`, `ConfigSniffer.kt`, `LinkParser.kt`, `XrayJsonParser.kt`, `JsonConfigParser.kt`, `ClashYamlParser.kt`, `WireguardConfParser.kt`, `OpenVpnConfParser.kt`

| Import Method | Android Behavior | Windows Equivalent | Status |
|---|---|---|---|
| **Share Links & Multi-Line Lists** | `vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, `hysteria2://`, `tuic://`, `anytls://`, `socks://`, `http://`, `wg://`, `wireguard://`, Base64 subscription payloads | Exact C# port of `ConfigSniffer` + `LinkParser` (verified against Android test vectors) | `UNTESTED` |
| **JSON Configs** | Xray JSON & sing-box JSON outbounds | Exact C# port of `XrayJsonParser` + `JsonConfigParser` | `UNTESTED` |
| **Clash / Meta / Hiddify YAML** | `ClashYamlParser` with honest skipped-proxy summary | Exact C# port of `ClashYamlParser` | `UNTESTED` |
| **WireGuard `.conf` & OpenVPN `.ovpn`** | Strict validation; OpenVPN rejects external file refs | Exact C# port + file picker + drag-and-drop onto window | `UNTESTED` |
| **Clipboard & Manual Paste** | One-click import from clipboard + manual text dialog | Clipboard button + `Ctrl+V` global paste shortcut | `UNTESTED` |
| **URL & Subscriptions** | Bounded HTTPS fetch (15s timeout, 4 MiB cap, gzip decode), auto-update every 12h | `HttpClient` bounded fetch (15s, 4 MiB, gzip) + background scheduler | `UNTESTED` |
| **QR Code** | Camera scan + Gallery image decode | **Image file QR decode** + **Clipboard image / Screen region QR capture** (ZXing.Net) + optional Windows webcam capture (no-camera PCs still have full QR support via screen/image) | `UNTESTED` |
| **OS Share / Deep Links** | `ACTION_SEND` / `ACTION_VIEW` intents via `SharedImportHub` | Windows custom URI protocol registration (`otared://`, `vless://`, `vmess://`, `trojan://`, `ss://`) + file associations (`.ovpn`, `.conf`) + single-instance pipe forwarding | `UNTESTED` |

---

## 5. Settings & Android-Only Behavior Mapping

| Android Feature / Setting | Android Source | Windows Equivalent | Status |
|---|---|---|---|
| **Network Settings** | MTU (`9000` / TUN MTU), Block Ads, Block QUIC (UDP/443), Bypass LAN, Allow Bypass, Auto-Reconnect, Auto-Connect (`MANUAL`/`AUTOMATIC`), Connect Timeout (`3/5/8/12s`) | All persisted in DPAPI-encrypted settings; wired directly into `sing-box` / `xray` / `openvpn` / `wireguard` configs | `UNTESTED` |
| **Engine & DNS Settings** | TUN Stack (`system`/`gvisor`/`mixed`), DNS Strategy (`prefer_ipv4`/`prefer_ipv6`/`ipv4_only`/`ipv6_only`), Remote DNS (`1.1.1.1`), Direct DNS (`223.5.5.5`), Plaintext VLESS/Trojan toggle | Identical settings wired into generated engine configs | `UNTESTED` |
| **Per-App Proxy (Package List)** | `perAppProxyEnabled`, Include/Exclude Android package names | **Per-Process Split Tunneling** (`process_name` / `process_path` rules in `sing-box` TUN route rules, with a running/installed `.exe` picker) | `UNTESTED` |
| **Android Notification & Foreground Service** | `OtaredVpnService`, `NotificationManagerCompatSafe` | **Windows System Tray Icon** (state-colored icon, right-click menu: Connect/Disconnect, Switch Profile, Mode TUN/Proxy, Show Window, Quit) + Windows Toast notifications for errors/Trade Mode alerts | `UNTESTED` |
| **Quick Settings Tile & Home Widget** | `OtaredTileService.kt`, `OtaredWidgetProvider.kt` | **System Tray single-click / quick menu** + **Global Hotkey** (optional) + Taskbar Jump List | `UNTESTED` |
| **Battery Optimization / MIUI Autostart** | `SettingsScreen.kt` stability card | **Start with Windows** (HKCU Run / Task Scheduler) + **Start Minimized to Tray** + Windows Service auto-recovery | `UNTESTED` |
| **EncryptedStore (AndroidKeyStore AES-GCM)** | `EncryptedStore.kt`, `OvpnCredentialsStore.kt` | **Windows DPAPI** (`ProtectedData.Protect` with `DataProtectionScope.CurrentUser` for UI data, `LocalMachine` + restricted ACL for service handoff) | `UNTESTED` |
| **60/90/120/144 Hz Refresh Rate** | `DisplayRefreshRateHelper.kt` | Native WinUI 3 DWM compositor automatically matches monitor refresh rate (60–240 Hz+) | `UNTESTED` |
| **ThermalGuard / Doze Watchdog** | `ThermalGuard.kt`, `EngineHealthMonitor.kt` | Power-state / Sleep-Resume (`SystemEvents.PowerModeChanged`) aware reconnect & watchdog | `UNTESTED` |

---

## 6. Windows Packaging, Security & Licensing

- **Installer:** Inno Setup `.exe` installer (installs UI app, registers `OtaredVpn.Service` for TUN mode, bundles verified official binaries + `wintun.dll`, creates Start Menu & Desktop shortcuts, clean uninstaller that stops service and restores proxy/routes).
- **Source & Licenses:** Full C# / WinUI 3 source under `windows/` in the repository; `THIRD_PARTY_NOTICES.md` updated with `sing-box` (GPL-3.0), `Xray-core` (MPL-2.0), `OpenVPN` (GPL-2.0), `WinTun` (GPL-2.0 / prebuilt signed driver), and `Vazirmatn` (OFL-1.1).
- **Zero-Secret Logging:** `SupportRedactor` applied to all logs, diagnostics exports, and support templates.

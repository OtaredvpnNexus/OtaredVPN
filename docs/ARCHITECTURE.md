# Architecture Overview

```text
UI (Jetpack Compose: Home / OpenVPN / WireGuard / Traffic / Settings / EngineManagement / Support)
        │
        ▼
ConnectionCoordinator (single-TUN arbitrationMutex + transitionSeq)
  ├── VpnConflictDetector (external TRANSPORT_VPN + internal engine checks)
  ├── EngineManager (isolated state, logs & Coming Soon gating)
  ├── SettingsRepository (DataStore + reactive Compose state)
  ├── ProfileRepository / WgTunnelRepository / OvpnRepository / EncryptedStore
  │
  ├── OtaredVpnService (sing-box libbox 1.14.x + WireGuard endpoint)
  └── OpenVpnEngine (:openvpn isolated process, OpenVPN3)
```

Core pure-JVM parsing, validation, config building, and policies live in the `:core` module for fast unit testing independent of Android.

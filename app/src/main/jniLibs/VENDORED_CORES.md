# Vendored Native Cores — OtaredVPN v2.2.0 Production Policy

In **OtaredVPN v2.2.0 (Code 160)**, ONLY the following three VPN engines are bundled and active:

1. **sing-box (`libbox.aar`, `libbox.so`)** — Primary proxy & TUN core (VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, SOCKS, HTTP, AnyTLS).
2. **OpenVPN (`io.github.tim06:openvpn:1.1.3-otared3`, `libovpn3.so`)** — Isolated `:openvpn` process for `.ovpn` profiles.
3. **WireGuard (`wireguard-go` via `sing-box` endpoint)** — Native WireGuard tunnels inside `sing-box`.

## Removed Non-Production Binaries (Coming Soon)

Per the v2.2.0 final release policy, experimental/upcoming core binaries (`libaether.so`, `libpsiphon-tunnel-core.so`) and Psiphon server assets (`psiphon_servers.dat`, `psiphon_servers.stamp`) have been removed from the release package:
- Zero unused native binaries are packaged into the APK/AAB (~17 MB compressed / ~39 MB uncompressed removed).
- Upcoming engines (Aether, Psiphon, Tor / Arti, v2fly) remain visible in Engine Management in a dimmed/disabled "Coming Soon" state with no process execution.

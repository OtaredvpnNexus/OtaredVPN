# Supported Protocols & Transports

- **VLESS:** TCP, WebSocket, gRPC, HTTPUpgrade, TLS, REALITY, Vision (`xtls-rprx-vision`), SNI, ALPN, Fingerprint, IPv4/IPv6. *Note: `xhttp` / `splithttp` is not supported by `sing-box 1.14` and is rejected transparently.*
- **VMess:** Base64 JSON & URL-style (`vmess://uuid@host:port?...`), TCP, WS, gRPC, HTTPUpgrade, TLS, SNI.
- **Trojan:** TCP, TLS, WS, gRPC, SNI, ALPN, Fingerprint.
- **Shadowsocks:** SIP002 & Legacy Base64, AEAD & 2022-blake3 ciphers.
- **Hysteria2 / TUIC / SOCKS / HTTP / AnyTLS:** Supported via `sing-box`.
- **WireGuard:** `wg-quick` `.conf` and `wg://`/`wireguard://` URIs (IPv4/IPv6, AllowedIPs, PersistentKeepalive, DNS, MTU, `reserved`).
- **OpenVPN:** Inline `.ovpn` profiles (UDP/TCP, `tls-crypt`/`tls-auth`, CA/cert/key, user/pass, `keepalive`, cipher adaptation).

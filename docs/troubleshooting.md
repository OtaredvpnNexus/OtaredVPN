# Troubleshooting Guide

- **`transport "xhttp" is not supported by the sing-box 1.14 core`:** The bundled `sing-box 1.14` core does not implement `xhttp`. Use a `ws`, `grpc`, `httpupgrade`, or `tcp+REALITY` profile instead.
- **Another VPN connection is active:** Disconnect any other active VPN app on the device before starting OtaredVPN.
- **OpenVPN `AUTH_FAILED: already active`:** Another session is currently using the same OpenVPN account on the server. OtaredVPN stops immediately without looping reconnects; disconnect the other device or wait for the server session to expire.
- **Plaintext VLESS/Trojan refused:** Verify **Engine Management → Advanced Engine Options → Allow plaintext VLESS / Trojan** is enabled (ON by default on clean installs).
- **Battery / background stops (Xiaomi / Samsung):** Exclude OtaredVPN from aggressive battery optimization / sleeping apps lists.
- **Import failures:** Confirm the link or file is self-contained (`.ovpn` files referencing external `.crt`/`.key` paths must use inline blocks).

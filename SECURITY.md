# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **OtaredVPN**, please **do not** disclose it in a public issue before maintainers can review it.

Contact the project maintainers privately with:
- Affected version (`versionName` and `versionCode`)
- Android version and device model
- Reproduction steps (with **all** real credentials, private keys, UUIDs, tokens, and server IPs removed)

## Security Practices

- **No Secret Logging:** Private keys, passwords, UUIDs, and tokens are masked or fingerprinted in logs.
- **Encrypted Storage:** Subscriptions and OpenVPN credentials use `AndroidKeyStore` AES-GCM encryption.
- **TLS Integrity:** Certificate validation is never globally disabled.
- **Plaintext Warning:** Plaintext VLESS/Trojan (`security=none`) carries an explicit warning and can be disabled in **Engine Management → Advanced Engine Options**.
- **Release Signing:** Signing keystores and passwords are supplied solely via environment variables and are excluded from Git via `.gitignore`.

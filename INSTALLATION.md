# Installation Guide — OtaredVPN

## APK vs AAB

- **APK (`OtaredVPN-v2.2.0-release.apk`):** Direct installation file for Android devices (`arm64-v8a`).
- **AAB (`OtaredVPN-v2.2.0-release.aab`):** Android App Bundle used for store distribution (e.g. Google Play). It **cannot** be installed directly like an APK.

## Installing on Android

1. Download `OtaredVPN-v2.2.0-release.apk` (or `OtaredVPN-v2.2.0-debug.apk` for testing).
2. Verify the SHA-256 checksum against `SHA256SUMS.txt`.
3. Enable *Install unknown apps* if prompted by Android.
4. Open the APK and tap **Install**.
5. Launch **OtaredVPN**, grant VPN permission when connecting, and grant Notification permission (Android 13+) for live status and conflict alerts.

## Updating

Install the newer APK directly over the existing version to preserve saved configurations and settings.

## First Connection

1. Go to **Home → Servers** (or the **OpenVPN** / **WireGuard** tab).
2. Import a link, `.conf`, `.ovpn`, JSON, YAML, QR code, or subscription URL.
3. Tap **Connect**.

# Build Guide — OtaredVPN

## Requirements

- **JDK:** 17 or newer
- **Android SDK:** `compileSdk 35`, `targetSdk 35`, `minSdk 24`
- **Architecture:** `arm64-v8a`
- **Gradle Wrapper:** Included (`./gradlew` / `gradlew.bat`)

## Commands

```bash
# Run unit tests (core + app)
./gradlew :core:test :app:testDebugUnitTest

# Build debug APK
./gradlew :app:assembleDebug

# Build R8 release APK & AAB
./gradlew :app:assembleRelease :app:bundleRelease
```

## Release Signing

Set these environment variables (never commit keystores or passwords):

- `OTARED_KEYSTORE` — path to `.jks` keystore file
- `OTARED_KEYSTORE_PASS` — keystore password
- `OTARED_KEY_ALIAS` — key alias
- `OTARED_KEY_PASS` — key password (defaults to keystore password)

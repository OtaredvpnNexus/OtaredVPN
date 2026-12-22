# Contributing to OtaredVPN

Thank you for your interest in contributing to **OtaredVPN**.

## Guidelines

1. **Preserve Working Engines** — Do not break or remove `sing-box`, `OpenVPN`, or `WireGuard` behavior.
2. **Honest Reporting** — Never claim protocol or transport support that is not genuinely implemented and tested.
3. **Security First** — Never commit signing keystores, passwords, server IPs, private keys, UUIDs, or real subscription URLs.
4. **Tests Required** — Add or update unit tests in `:core:test` or `:app:testDebugUnitTest` for bug fixes and new logic.
5. **Bilingual Strings** — Keep English (`res/values/strings.xml`) and Persian (`res/values-fa/strings.xml`) string keys in parity.

## Development Workflow

```bash
./gradlew :core:test :app:testDebugUnitTest
./gradlew :app:assembleDebug
```

Open a pull request using `.github/PULL_REQUEST_TEMPLATE.md` describing the root cause, changes, and test verification.

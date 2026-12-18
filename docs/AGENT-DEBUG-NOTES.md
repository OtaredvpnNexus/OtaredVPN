# AGENT-DEBUG-NOTES.md — how to build, test, verify, and read logs

Companion to `docs/HANDOFF-STATE.md`. Written for the agent/developer taking over locally.

---

## 1. Build & test

```bash
# Requirements: JDK 17, Android SDK (platform 34), no network needed for libbox (bundled AAR)
./gradlew :core:test :app:test          # unit tests — 227 green at code112
./gradlew :app:assembleRelease          # signed APK; keystore/otared-release.jks (passwords in docs/BUILD.md)
./gradlew :app:assembleDebug            # unsigned debug build
```

- `versionCode/versionName` live in `app/build.gradle.kts` (~line 289; code112 = `2.9.22`). Raise the code for every device-test build so installs are distinguishable.
- The release signing config is already wired to `keystore/otared-release.jks` — do NOT lose that file or the user cannot update installed devices (signature-locked updates).
- **Never trust that your change is in the APK — verify it in the dex:**

```bash
unzip -p OtaredVPN-v2.9.22-codeNNN.apk classes.dex > /tmp/cNNN.dex
strings /tmp/cNNN.dex | grep -c 'wg evidence'          # marker present?
strings /tmp/cNNN.dex | grep 'v112\|wg-core:' | head   # version-tagged strings
```
  All prior versions were verified this way (see docs/history/FINAL-REPORT-code103/104 for method). Log-marker strings are the cheapest reliable fingerprint.

## 2. Code map (where to change things)

| Area | File | Notes |
|---|---|---|
| sing-box config emission (WG + VLESS + proxies) | `core/src/main/kotlin/io/otared/core/builder/SingBoxConfigBuilder.kt` | TUN inbound at ~line 271; `effectiveMtu()` at line 80 (WG cap 1420, else 1400); the v112 TUN-address fix is at lines 275-295. Every non-obvious decision has a comment citing the device log that motivated it. |
| WG engine / probes / verdict | `app/src/main/kotlin/io/otared/vpn/engine/WireGuardEngine.kt` | tunnel fingerprint (`wg fp=`), endpoint bind, resolved-MTU log (v112). |
| OpenVPN engine (creds gate, node pinning, witness) | `app/src/main/kotlin/io/otared/vpn/engine/OpenVpnEngine.kt` | creds gate ~line 1267-1379 (v109-v111); PKI node pinning ~line 699-730 (v110); v112 "CONNECTED is authoritative" policy ~line 382-388. |
| ovpn3-minimal whitelist | `core/src/main/kotlin/io/otared/core/parser/Ovpn3Minimal.kt` | The core build ignores auth-user-pass FILES; creds must go through the app-side gate, and `auth-user-pass` line must survive the whitelist (`keepLine` at line 101). |
| ovpn3 compat directives | `core/src/main/kotlin/io/otared/core/parser/OpenVpn3Compat.kt` | pkcs12 detection (v112), forbidden-directive list at line 26. |
| Import diagnostics | `core/src/main/kotlin/io/otared/core/diagnostics/ImportDiagnostics.kt` + engine wiring | Source of the false 75s ERROR — open item. |
| Service front controller, verdict texts | `app/src/main/kotlin/io/otared/vpn/engine/OtaredVpnService.kt` | `wg verdict:` text at line 892 contains the official-app discriminator. |
| WG conf parsing | `core/src/main/kotlin/io/otared/core/parser/WireguardConfParser.kt` | `Address=`, `MTU=`, `AllowedIPs=` handling; `addresses` feed the v112 TUN fix. |
| Dump the emitted sing-box config | `core/src/test/kotlin/io/otared/core/DumpWgConfigMain.kt` | Run it to print config JSON for a sample conf — compare field-by-field with wg-quick. |

## 3. Getting a usable device log (ask the user for this exact thing)

The engine already writes self-contained diagnostics; a log is useful only if it contains these markers (each has a `EngineLog.step` call):

1. **Import:** `ImportDiagnostics` output — check for the false `ERROR ... (75000ms)`.
2. **Config:** the dumped sing-box / ovpn text (`wg-core:` / `ovpn conf:` lines) — verify Address=, mtu, endpoint, whitelist survival.
3. **WG:** `wg fp=` (tunnel fingerprint — must be stable across retries), handshake result, `wg evidence:` line, `wg verdict:`.
4. **OpenVPN:** creds gate lines (`usernameChars/passwordChars`, `delivered userPresent=`, `stored=`), core state transitions, `ovpn:` step lines, and any core-native `Creds:` line.
5. The UI has a support/diagnostics screen (`SupportScreen.kt` / `SupportCenter.kt`) that packages this; alternatively `adb logcat` filtered by the app pid.

Ask the user to: install, connect WG first then OpenVPN, wait ~60 s each, then export/send the full diagnostic. One log per protocol, clearly labeled with the versionCode they tested.

## 4. Log-reading pitfalls learned the hard way

- **A verdict is a hypothesis, not a measurement.** v110-v111 verdicts blamed provider NAT/ip_forward for WG zero-return — wrong; the v112 TUN-address fix was the real client-side cause candidate. Always re-check the emitted CONFIG bytes before blaming the server.
- **`Creds: UsernameEmpty/PasswordEmpty` is by-design for profiles without `auth-user-pass`** (code100 report). Only treat it as a bug when the profile needs creds AND the app-side gate says delivered.
- **The 75 s import monitor and the binder witness can both lie** (state callbacks not reaching the app). Don't conclude "core hung" from their absence alone.
- **Old crash-buffer SIGABRTs** (`beginBroadcast() called while already in a broadcast`, pid changes) are stale entries from previous sessions — check pids/timestamps before chasing them.
- **Endpoint hostnames must be resolved before connection** (break-the-loop rule: resolving through the tunnel itself never completes). If a new feature adds a route that can capture the resolver's own traffic, you reintroduced the loop.
- **`sing-box check` (CLI) FATALs without `domain_resolver`** but on-device libbox v1.14.4 runs fine without it — do not "fix" the config for the CLI checker; the verified-era configs had no `domain_resolver` string in the dex.
- **MTU story:** libbox defaults a TUN without `mtu` to 9000 (device-proven); `effectiveMtu()` caps WG at 1420. If a log shows 9000 again, find the code path that bypassed `ProfileRepository`/engines when building `EngineSettings`.
- **Files keep getting lost to sandbox/workspace reverts** (happened twice: code99, code110 rebuilds). On your local machine this is why the tree should be committed + tagged (e.g. `git tag code112`) BEFORE you change anything.

## 5. Testing conventions in this repo

- Unit tests live in `core/src/test/...` (30 files) + `app/src/test/...`; they run on the JVM (Robolectric for app). New engine-policy behavior gets a `vNNN`-tagged test class (see `WgConfigV102Test.kt`, `Ovpn3MinimalV103Test.kt` for the pattern).
- The codebase documents itself with `v<code>: <reason>` comments referencing device logs — keep that convention; it is what made the §2 code map possible.
- Sample provider-style configs for tests: `core/src/main/kotlin/io/otared/core/testutil/SampleConfigGenerator.kt`.
- There is a fuzz test (`ConfigSnifferFuzzTest.kt`) for the config sniffer — extend it if you touch parsers.

## 6. Deliverables & conventions used so far

- Every device-test build: signed APK named `OtaredVPN-v2.9.22-codeNNN.apk` + a short report (`FINAL-REPORT-codeNNN.md`) listing: what the log showed, root cause, what changed, what to verify next. The user tests, sends a log, the cycle repeats.
- Reports for code98-105 are in `docs/history/`; code106-112 have no per-version report (they were session-delivered) — HANDOFF-STATE.md §3 is the only record.
- App language: the UI is Persian-first; user communication happens in Persian. Engineering docs in this repo are English (with Persian reports in history/).

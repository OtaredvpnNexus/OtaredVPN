# HANDOFF-STATE.md — OtaredVPN: what was done and what was NOT done

**Written for:** the AI agent / developer taking over this project on a local machine.
**State snapshot:** 2026-11-26, source tree at `v2.9.22 (versionCode = 112)`, git tree clean.
**Read this together with:** `docs/AGENT-DEBUG-NOTES.md` (build/test/log instructions) and `docs/history/FINAL-REPORT-code*.md` (detailed per-version reports).

---

## 1. What this project is

OtaredVPN is an Android VPN client (Kotlin, Jetpack Compose, `minSdk` arm64) that drives **sing-box (libbox AAR v1.14.4)** for WireGuard + VLESS/proxy profiles and a **modified ovpn3 core (tim06 / "otared3" AAR)** for OpenVPN. Trade Mode (trading-optimized connection policies) rides on top of the same engines.

- `app/` — UI + VPN service + engines: `engine/OtaredVpnService.kt` (front controller), `engine/WireGuardEngine.kt`, `engine/OpenVpnEngine.kt`, `engine/ConnectionCoordinator.kt`.
- `core/` — pure-Kotlin library: config parsers (`parser/LinkParser.kt`, `Ovpn3Minimal.kt`, `OpenVpn3Compat.kt`, `WireguardConfParser.kt`, …), sing-box config builder (`builder/SingBoxConfigBuilder.kt`), diagnostics. 100% unit-testable off-device.
- `local-maven/` + `app/libs/libbox.aar` — bundled dependencies so the build works without extra repos.
- `keystore/otared-release.jks` — release signing key (passwords in `docs/BUILD.md`).
- Full unit-test suite: **227 tests, green at the code112 build** (`./gradlew :core:test :app:test`).

## 2. THE central problem this codebase is chasing

**The user's provider configs (iranmehr.ir) connect fine in the provider's official apps but fail in OtaredVPN — on the SAME device, SAME network, SAME account, for BOTH WireGuard and OpenVPN.** That premise (confirmed by the user against multiple nodes/configs) proves the root cause is **client-side**, not the provider.

Two concrete failure signatures from the last device log (v2.9.22 **code111**, 2026-11-25 evening):

### 2a. WireGuard: handshake answered, data plane dead
- Endpoint injected `81.28.254.97:443`, tunnel fingerprint `e919c072`, handshake **ANSWERED in 154 ms** — keys, peer identity, UDP path all fine.
- Then 6 consecutive dns+http egress probes timed out at 5002 ms, **13 app flows with ZERO return bytes**.
- Log marker to find it: `wg evidence: handshake ANSWERED + 13 app flows ZERO return bytes`.
- Root-cause hypothesis (fixed in v112, see §3): the TUN interface was given a **hardcoded address `172.19.0.1/30`** instead of the config's own `Address=`. A handshake carries no inner IP so it succeeds; every data packet then carries a FOREIGN source IP and the server's cryptokey routing drops it. This exactly reproduces "handshake OK + zero bytes back while the official app works on the same conf".

### 2b. OpenVPN: TLS fine, data plane / creds pipeline broken
- TLS verifies on both transports: TCP `5212 → NETWORK_EOF_ERROR (out=1024/in=3444)`; UDP `2500 → VERIFY OK depth=1/0 (CN=iranmehr.ir / *.iranmehr.ir)` then `KEEPALIVE_TIMEOUT`.
- Historic marker `Creds: UsernameEmpty/PasswordEmpty` (code96 log) proved the ovpn3 core authenticates with EMPTY credentials; that library never calls `provide_creds` and **ignores auth-user-pass files**, so creds must be injected through the app-side gate (`OpenVpnEngine.kt` creds gate, v109–v111 work).
- In the code111 log the app-side gate looked healthy (`usernameChars=11/passwordChars=4`, `delivered userPresent=true`, `stored=true`), but a core-side proof that the creds were actually USED was never captured.
- Also unresolved: `ImportDiagnostics ERROR "core reported NO state on the ovpn3-minimal text (75000ms)"` — the 75 s import monitor reported a false ERROR while the import visibly proceeded.
- Binder `CONNECTING→CONNECTED` events were never observed by the log witness even while the core printed CONNECTED.

## 3. What WAS done (version history)

Reports for code98–105 are verbatim in `docs/history/` (they are in Persian; the engineering content is the point). code106–112 exist only in the session history and in code comments tagged `v106`…`v112` — summarized here:

| Build | What changed |
|---|---|
| code98 | Post-log-97 analysis: SIGABRT crash confirmed fixed; empty-creds auth identified as the remaining OpenVPN cause; creds gate (v97) chain audited line by line. |
| code99 | Full UI restoration after a sandbox wipe reverted the repo (original Components/4 screens restored, 1856 lines). |
| code100 | OpenVPN deep-dive: proved via bytecode/dex that `OtaredSafeCallbackList` is active in the otared3 AAR; established that `Creds: UsernameEmpty/PasswordEmpty` is *by-design* for profiles without `auth-user-pass`; code100 session successfully connected to `81.28.254.71` (historical proof WG works in this app with sing-box). |
| code101 | Tree recovery + SAFE-MODE false-positive fix (`markUiAlive` was never wired); restored files committed to git. |
| code103 | Historical comparison code100 vs code101 at dex level: no app-side WG regression; the failing session used a different tunnel/server (`81.28.254.107`) whose server-side data plane was dead; `libbox.so` identical (59,778,832 bytes, sing-box v1.14.4); **no libwg** — WG always runs inside sing-box. |
| code104 | Targeted restoration of the WG path to the exact verified code100 behavior (removed the v102 `default_domain_resolver` emission again; config bytes back to verified-era shape). |
| code105 | Architecture restoration of ONLY the VPN connection mechanics from the known-working 2.9.9 (versionCode 50) era, keeping all current UI/Trade features; no global rollback. |
| code106 | WireGuardEngine: evidence-driven amendment after the code105 device log. |
| code107 | WG tunnel identity fingerprint (stable fingerprint over tunnel params, marker `wg fp=`) + peer-key discriminant in the verdict text. |
| code108 | OpenVPN PKI/creds completeness audit (the "one remaining app-side" check before connecting). |
| code109 | WG root-cause fixes: real interface index instead of a constant (`DefaultNetworkMonitor.kt`), endpoint socket hard-bound to the physical NIC (`SO_BINDTODEVICE`) in both `WireGuardEngine.kt` and the sing-box config (`SingBoxConfigBuilder.kt`). |
| code110 | (a) WG TUN MTU capped at **1420** for WG / 1400 otherwise via `EngineSettings.effectiveMtu()` (the sing-box config previously defaulted TUN MTU to 9000 → fragmentation excluded as a cause); (b) OpenVPN node pinning now prefers **PKI-verified** nodes (real TLS handshake of each candidate against the profile's own `<ca>`; a protocol-proven node whose cert mismatches dies `CERT_VERIFY_FAIL`); (c) several files lost to a workspace revert were rebuilt (`OtaredLocale`, `EngineLog`, `ServerAddressResolver`, `OvpnRepository`, `WgTunnelRepository`); (d) explicit credentials entry offered for every OpenVPN profile. |
| code111 | User-typed creds stay attached to the PROFILE (persist across node switches); null/blank creds fall back to stored ones (fixes a cred-less switch seen in the 20:30 log); creds gate also runs when the user just ENTERED creds. |
| code112 (current) | **(a) WG DATA-PLANE FIX** — the sing-box TUN inbound now gets the profile's own `Address=` (`SingBoxConfigBuilder.kt:275-295`), removing the hardcoded `172.19.0.1/30` that made every data packet carry a foreign source IP (see §2a). **(b) OpenVPN policy change** (`OpenVpnEngine.kt:382-388`) — a core-reported CONNECTED is authoritative; late/failed egress probes no longer tear the tunnel down ("egress dead in 13 s" verdicts were killing live tunnels). **(c) pkcs12 handling** (`OpenVpn3Compat.kt:36-42`) — both the `pkcs12 file.p12` directive AND the inline `<pkcs12>` block are detected, so such profiles route through the compat path instead of being silently mis-parsed. **(d) Resolved-MTU logging** (`WireGuardEngine.kt:323`) — the TUN MTU actually emitted is logged, to resolve the code111 ambiguity where the dumped config said 9000 but openTun said 1420. 227 unit tests green; signed release built and delivered. |

**Current app behavior on verdicts (v110-v112):** WG verdict text explicitly tells the user: if the OFFICIAL app also fails to browse on the same conf, the peer's data plane is broken provider-side (re-provision the config); if the official app browses, it's this client — send the log. This discriminator already ran: the user confirmed the official app works → client-side root cause.

## 4. What was NOT done (open items — pick up here)

1. **code112 was NEVER tested on a device.** It was built 2026-11-25 21:07 and delivered; the user's last tested build was code111. The FIRST task for the new agent: have the user install code112 and capture a log (see AGENT-DEBUG-NOTES.md §3), then verify:
   - WG: handshake answered **AND return bytes > 0** on the egress probes (the `wg evidence:` line must no longer say ZERO return bytes).
   - WG: the logged resolved TUN MTU is **1420** (not 9000) — closes the §2a ambiguity.
   - OpenVPN: core-side log shows the delivered credentials being USED (non-empty `Creds:` from the core), then data flowing on UDP 2500 / TCP 5212.
2. **No device test matrix beyond the user's single device/network.** Everything is tuned against iranmehr.ir nodes (`81.28.254.x`) from inside Iran. Other providers/regions are untested.
3. **ImportDiagnostics 75 s monitor still emits false ERRORs** ("core reported NO state … 75000ms") while imports proceed. Root cause not fixed — needs state-callback wiring check (binder events reaching the witness never fired either; both point at the same core→app state plumbing).
4. **OpenVPN creds end-to-end proof missing.** The app-side gate delivers creds, but there is no captured log line proving the ovpn3 core consumed them. If code112 still fails with empty-creds auth markers, the next suspects are: the `Ovpn3Minimal` whitelist stripping something the core needs (see the whitelist in `Ovpn3Minimal.kt` — it deliberately keeps `auth-user-pass`), or the core's creds API being called before the profile is loaded.
5. **OpenVPN TCP `NETWORK_EOF_ERROR` on 5212** was never explained beyond "server closed after TLS verify with empty creds". If creds prove fixed and TCP still EOFs, compare byte counts with the official app's successful TCP session.
6. **evidence-probe quality:** the dns+http egress probes (5002 ms timeout × 6) have a fixed budget; on slow Iranian mobile networks a working tunnel can still fail all 6 probes (this is exactly what v112(b) mitigates for OpenVPN, but WG probe verdicts still use the same budget).
7. **`SingBoxConfigBuilder` defaults `TunSettings.mtu = 9000`** (line 22) — engine paths now cap via `effectiveMtu()`, but any future call site that builds `EngineSettings` without going through `ProfileRepository`/engines will silently emit 9000 again. Consider changing the default to 1420 in a future cleanup.
8. **Git hygiene:** commits are UUID-named (sandbox-generated), no tags. If continuing versioned work, tag the current tree (e.g. `code112`) before changing anything.
9. Nothing was done about battery-optimization/vendor-specific kill behavior on OEMs; the user never reported that path failing.

## 5. Known-good reference points (do not lose these)

- **code100 is the verified-working historical APK** for WG via sing-box (session to `81.28.254.71`). Its dex is the reference for "config bytes of the verified era" (`download/OtaredVPN-v2.9.22-code100.apk`).
- **Official provider app works** with the same WG conf and the same OVPN profile — any fix must preserve behavior parity with what those apps emit (wg-quick semantics: conf `Address=` onto the TUN, conf `MTU` respected, endpoint as-is).
- The dex-verified builds (code100, code101) contain NO `domain_resolver` string — do not reintroduce `default_domain_resolver` into the sing-box config; standalone `sing-box check` FATALs without it but the on-device libbox v1.14.4 runs fine (device-proven).
- sing-box v1.14.4 (`libbox.aar`) is the frozen engine version; upgrading it invalidates every "device-proven" comment in this tree.

## 6. Suggested first move for the new agent (priority order)

1. Read `docs/AGENT-DEBUG-NOTES.md` (build + log capture + markers).
2. Get a code112 device log for BOTH protocols from the user; run the three verifications in §4.1.
3. If WG return bytes are still 0 with the conf's Address= on the TUN → the discriminator shifts to peer/server-side AllowedIPs vs. assigned tunnel IP; dump the emitted sing-box config (there is `DumpWgConfigMain.kt` in core tests) and compare field-by-field with what wg-quick would produce.
4. If OpenVPN still shows empty-creds auth → instrument the otared3 Creds API call site and capture the core-side proof; check `OpenVpn3Compat`/`Ovpn3Minimal` output text on the real provider profile.
5. Fix the ImportDiagnostics/binder state plumbing (§4.3) — it corrupts every diagnosis.

# Vendored tunnel cores — provenance & license notices (v134)

## What was vendored and from where

| File | Size (B) | SHA256 (first 16 hex) | Source |
|---|---|---|---|
| `app/src/main/jniLibs/arm64-v8a/libaether.so` | 18,056,192 | `7ee95f26cfd8a91e...` | `Otared Multi-Engine_2.4.1-P76_arm64-v8a.apk` → `lib/arm64-v8a/libaether.so` |
| `app/src/main/jniLibs/arm64-v8a/libpsiphon-tunnel-core.so` | 20,934,152 | `04906d812f9c8a47...` | same APK → `lib/arm64-v8a/libpsiphon-tunnel-core.so` |
| `app/src/main/assets/psiphon_servers.dat` | 317,000 | `13ac0a4739cea495...` | same APK → `assets/psiphon_servers.dat` |
| `app/src/main/assets/psiphon_servers.stamp` | 11 | (list stamp) | same APK → `assets/psiphon_servers.stamp` |

The source APK was downloaded from the official upstream release page
(`github.com/Otared Multi-Core`, tag `2.4.1-P76`) and its **sha256 matched the
hash published with the release**:
`0acab9ee76cb7695783a7fedde0b0a154c60dda092d80f64f96c6e883ad97bbe`.
The individual file hashes above were computed from the extracted files.

Full SHA256 values are recorded in the v134 section of
`AUDIT/MULTI_ENGINE_AUDIT/ENGINE_INTEGRATION_STATUS.md`.

## How the cores run (the Otared Multi-Engine method, verified in Otared Multi-Engine source)

- The cores ship as `lib*.so` files so the APK installer extracts them with
  **execute permission** into `nativeLibraryDir`; `CoreProcessHost` execs
  `libaether.so` via `ProcessBuilder` from there.
- Environment: `HOME` = app-private work dir, `TMPDIR` = cache dir; for the
  Psiphon mode `AETHER_PSIPHON_BIN` points at `libpsiphon-tunnel-core.so`
  and `AETHER_PSIPHON_DIR` is its state dir (the same contract Otared Multi-Engine uses).
- The Aether core opens `--bind 127.0.0.1:1819`; the Psiphon mode adds
  `--psiphon-only --psiphon-bind 127.0.0.1:1821 --psiphon-server-entries
  <shipped list>`.
- **Zero interference with the main engine**: the shared sing-box service
  remains the only TUN owner. The builder swaps the direct proxy outbound
  for a `socks` outbound (tag `proxy`) into the core listener, so TUN,
  DNS-guard, egress verification, reconnect and kill-switch machinery are
  untouched. Any core failure falls back to the direct sing-box path.

## Licenses

- `libaether.so` — Aether core (Xray-core/Aether): **GNU AGPL-3.0**.
- `libpsiphon-tunnel-core.so` — psiphon-tunnel-core (Psiphon-Labs): **GNU GPL-3.0**.
- `psiphon_servers.dat` — Psiphon-Labs signed server list (GPL-3.0 project data).

Distribution obligation: AGPL-3.0/GPL-3.0 require the corresponding source
availability and license notices for any distribution of this APK. Keep this
file and the upstream repo URLs with any build you ship; the upstream sources
are public (Xray-core/Aether, Psiphon-Labs/psiphon-tunnel-core). The Otared Multi-Engine
reference implementation (Otared Multi-Core) documents the exact build
recipes (`compile-aether.sh`, `compile-psiphon.sh`).

## Known unknowns (device verification pending)

- First-run identity/key bootstrap of the aether core on a real device
  (Otared Multi-Engine manages key registration flows around it; our first release runs
  the core with Otared Multi-Engine's environment recipe and surfaces all core output in
  the engine log so any missing-step message is visible immediately).
- Actual latency/throughput of each core vs the direct path — the AUTO
  selector's measurements are meaningful only after on-device confirmation.

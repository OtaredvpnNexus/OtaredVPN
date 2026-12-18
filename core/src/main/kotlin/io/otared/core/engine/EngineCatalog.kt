package io.otared.core.engine

/**
 * v133 — ENGINE CATALOG: the formal implemented / unavailable / unsupported
 * classification with verified provenance, replacing prose-only notes.
 *
 * Every entry carries:
 *  - [availability]: IMPLEMENTED (a real engine the app runs today),
 *    UNAVAILABLE_TECHNICAL (legitimate desire + a specific, documented
 *    technical blocker), UNSUPPORTED_SCOPE (excluded by the project's
 *    no-circumvention/stealth scope, independent of technical feasibility);
 *  - [provenance]: upstream repo, license, artifact policy and the evidence
 *    checked on 2026-11-30;
 *  - [blockerEn]/[blockerFa]: the EXACT reason, user-visible in diagnostics;
 *  - [runtimeCheck] (implemented engines only): a REAL runtime probe — never
 *    a hardcoded true.
 *
 * Zero-fabrication contract (pinned by EngineCatalogTest): no engine is
 * classified IMPLEMENTED without a registered real adapter, and no entry
 * claims runtime capability it does not probe.
 *
 * Provenance verified 2026-11-30:
 *  - sing-box: SagerNet/sing-box, BSD-3-Clause; bundled as the pinned libbox
 *    AAR (vendored-core policy documented since v125).
 *  - WireGuard: wireguard-go based native engine (MIT upstream), bundled.
 *  - OpenVPN: patched OpenVPN3 AAR (tim06 / basevpnprotocols-otared3),
 *    provenance caveat documented since v125 — flagged, not hidden.
 *  - Xray-core: XTLS/Xray-core (GPL-3.0), official wrapper XTLS/libXray
 *    (MIT, API v3 single Invoke entrypoint, core pin v26.11.9). Blockers
 *    verified from the libXray README: (1) "Do not load libXray together
 *    with another independently built Go, cgo, or gomobile library in the
 *    same executable or process" — this app already embeds libbox, so a
 *    same-process AAR is contractually a hard conflict; (2) no published
 *    Android AAR asset could be verified from the release page; producing
 *    one requires Go/gomobile/NDK (absent in the build environment);
 *    (3) TUN ownership via `xray.tun.fd` env would require a NEW isolated
 *    process + VpnService fd handoff — unverifiable without a device and
 *    outside the zero-regression budget of this cycle. The Xray protocol
 *    family is already executed by the bundled sing-box core.
 *  - Aether: CluvexStudio/Aether v2.4.0, AGPL-3.0-only, Rust — its entire
 *    function is a censorship-circumvention tunnel (WARP/MASQUE), so it is
 *    out of scope by policy, not merely unbuilt.
 *  - Psiphon: Psiphon-Labs/psiphon-tunnel-core, GPL-3.0; an official
 *    Android library Maven path exists (psiphon-tunnel-core-Android-library,
 *    v2.0.38+ referenced upstream) — a technical path EXISTS, but the
 *    component itself IS the circumvention system, hence UNSUPPORTED_SCOPE.
 */
enum class EngineAvailability { IMPLEMENTED, UNAVAILABLE_TECHNICAL, UNSUPPORTED_SCOPE }

data class EngineProvenance(
    val repoUrl: String,
    val license: String,
    val artifactPolicy: String,
    val verifiedOn: String,
)

data class EngineCatalogEntry(
    val id: String,
    val title: String,
    val availability: EngineAvailability,
    val provenance: EngineProvenance? = null,
    val blockerEn: String = "",
    val blockerFa: String = "",
    val integrationNote: String = "",
    /** Real runtime probe for IMPLEMENTED engines only; null otherwise. */
    val runtimeCheck: (() -> Boolean)? = null,
)

object EngineCatalog {

    /** Core adapter ids — mirrors EngineId names; kept as strings so
     *  investigated-but-not-integrated engines can share the same catalog. */
    const val SINGBOX = "SINGBOX"
    const val WIREGUARD = "WIREGUARD"
    const val OPENVPN = "OPENVPN"
    const val V2FLY = "V2FLY"
    const val AETHER = "AETHER"
    const val PSIPHON = "PSIPHON"
    const val TOR = "TOR"

    val ENTRIES: List<EngineCatalogEntry> = listOf(
        EngineCatalogEntry(
            id = SINGBOX,
            title = "sing-box (libbox)",
            availability = EngineAvailability.IMPLEMENTED,
            provenance = EngineProvenance(
                repoUrl = "https://github.com/SagerNet/sing-box",
                license = "BSD-3-Clause (upstream)",
                artifactPolicy = "pinned vendored libbox AAR, arm64-v8a (core pin documented)",
                verifiedOn = "2026-11-30",
            ),
            integrationNote = "default engine for the proxy protocol family; CONNECTED only after verified egress",
            runtimeCheck = {
                EngineRegistry.byId(EngineId.SINGBOX)?.capabilities?.available == true
            },
        ),
        EngineCatalogEntry(
            id = WIREGUARD,
            title = "native WireGuard engine",
            availability = EngineAvailability.IMPLEMENTED,
            provenance = EngineProvenance(
                repoUrl = "https://github.com/WireGuard/wireguard-go",
                license = "MIT (upstream wireguard-go)",
                artifactPolicy = "bundled source-built engine, dedicated TUN service",
                verifiedOn = "2026-11-30",
            ),
            integrationNote = "wg-quick tunnels; kept as the most reliable WireGuard path",
            runtimeCheck = {
                EngineRegistry.byId(EngineId.WIREGUARD)?.capabilities?.available == true
            },
        ),
        EngineCatalogEntry(
            id = OPENVPN,
            title = "OpenVPN3 engine (:openvpn process)",
            availability = EngineAvailability.IMPLEMENTED,
            provenance = EngineProvenance(
                repoUrl = "https://github.com/OpenVPN/openvpn3",
                license = "AGPL-3.0 (upstream); patched tim06 AAR — provenance caveat documented since v125",
                artifactPolicy = "bundled AAR, isolated remote process owns its TUN",
                verifiedOn = "2026-11-30",
            ),
            integrationNote = "self-contained .ovpn profiles",
            runtimeCheck = {
                EngineRegistry.byId(EngineId.OPENVPN)?.capabilities?.available == true
            },
        ),
        EngineCatalogEntry(
            id = AETHER,
            title = "Aether (Coming Soon)",
            availability = EngineAvailability.UNAVAILABLE_TECHNICAL,
            provenance = EngineProvenance(
                repoUrl = "https://github.com/Xray-core/Aether",
                license = "AGPL-3.0 (not bundled in v2.2.0 production release)",
                artifactPolicy = "not bundled in v2.2.0 production release — scheduled for a future update",
                verifiedOn = "2026-12-18",
            ),
            blockerEn = "This engine is under development and will be added to OtaredVPN in future updates.",
            blockerFa = "این هسته در حال توسعه است و در به‌روزرسانی‌های آینده به OtaredVPN اضافه خواهد شد.",
            integrationNote = "v2.2.0 production policy: only sing-box, OpenVPN, and WireGuard are active; Aether binary removed from release packaging.",
        ),
        EngineCatalogEntry(
            id = PSIPHON,
            title = "Psiphon (Coming Soon)",
            availability = EngineAvailability.UNAVAILABLE_TECHNICAL,
            provenance = EngineProvenance(
                repoUrl = "https://github.com/Psiphon-Labs/psiphon-tunnel-core",
                license = "GPL-3.0 (not bundled in v2.2.0 production release)",
                artifactPolicy = "not bundled in v2.2.0 production release — scheduled for a future update",
                verifiedOn = "2026-12-18",
            ),
            blockerEn = "This engine is under development and will be added to OtaredVPN in future updates.",
            blockerFa = "این هسته در حال توسعه است و در به‌روزرسانی‌های آینده به OtaredVPN اضافه خواهد شد.",
            integrationNote = "v2.2.0 production policy: only sing-box, OpenVPN, and WireGuard are active; Psiphon binary and server asset removed from release packaging.",
        ),
        EngineCatalogEntry(
            id = TOR,
            title = "Tor / Arti (Coming Soon)",
            availability = EngineAvailability.UNAVAILABLE_TECHNICAL,
            provenance = EngineProvenance(
                repoUrl = "https://gitlab.torproject.org/tpo/core/arti",
                license = "MIT/Apache-2.0 (not bundled in v2.2.0 production release)",
                artifactPolicy = "not bundled in v2.2.0 production release — scheduled for a future update",
                verifiedOn = "2026-12-18",
            ),
            blockerEn = "This engine is under development and will be added to OtaredVPN in future updates.",
            blockerFa = "این هسته در حال توسعه است و در به‌روزرسانی‌های آینده به OtaredVPN اضافه خواهد شد.",
            integrationNote = "v2.2.0 production policy: disabled/coming soon; zero process execution.",
        ),
        EngineCatalogEntry(
            id = V2FLY,
            title = "v2fly (Coming Soon)",
            availability = EngineAvailability.UNAVAILABLE_TECHNICAL,
            provenance = EngineProvenance(
                repoUrl = "https://github.com/v2fly/v2ray-core",
                license = "MIT",
                artifactPolicy = "not bundled in v2.2.0 production release — sing-box handles VLESS/VMess/Trojan/Shadowsocks",
                verifiedOn = "2026-12-18",
            ),
            blockerEn = "This engine is under development and will be added to OtaredVPN in future updates.",
            blockerFa = "این هسته در حال توسعه است و در به‌روزرسانی‌های آینده به OtaredVPN اضافه خواهد شد.",
            integrationNote = "Honestly listed as Coming Soon; never selectable or executed.",
        ),
    )

    fun byId(id: String): EngineCatalogEntry? = ENTRIES.firstOrNull { it.id == id }

    fun implemented(): List<EngineCatalogEntry> =
        ENTRIES.filter { it.availability == EngineAvailability.IMPLEMENTED }

    fun unavailable(): List<EngineCatalogEntry> =
        ENTRIES.filter { it.availability == EngineAvailability.UNAVAILABLE_TECHNICAL }

    fun unsupported(): List<EngineCatalogEntry> =
        ENTRIES.filter { it.availability == EngineAvailability.UNSUPPORTED_SCOPE }

    /**
     * Actual runtime availability. Returns null for engines that are not
     * IMPLEMENTED (they have no runtime to probe — never a fake false).
     */
    fun runtimeAvailability(id: String): Boolean? =
        byId(id)?.let { it.runtimeCheck?.invoke() }

    /** One-line registry summary for diagnostics reports (EN, redaction-safe). */
    fun summaryLine(): String = buildString {
        append("registry: ")
        append(implemented().joinToString("/") { it.id.lowercase() })
        append(" IMPLEMENTED")
        if (unavailable().isNotEmpty()) {
            append("; ")
            append(unavailable().joinToString("/") { it.id.lowercase() })
            append(" UNAVAILABLE(technical)")
        }
        if (unsupported().isNotEmpty()) {
            append("; ")
            append(unsupported().joinToString("/") { it.id.lowercase() })
            append(" UNSUPPORTED(scope)")
        }
    }
}

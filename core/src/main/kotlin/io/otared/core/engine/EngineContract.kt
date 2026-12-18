package io.otared.core.engine

import io.otared.core.model.ConfigType
import io.otared.core.model.ConnectionPhase
import io.otared.core.parser.ClashYamlParser
import io.otared.core.parser.ConfigSniffer
import io.otared.core.parser.JsonConfigParser
import io.otared.core.parser.LinkParser
import io.otared.core.parser.OpenVpnConfParser
import io.otared.core.parser.WireguardConfParser
import io.otared.core.parser.XrayJsonParser

/**
 * Connectivity-parity audit (master prompt Phase 3): the UNIFIED ENGINE
 * CONTRACT for the multi-engine architecture.
 *
 * OtaredVPN runs three real engines (sing-box/libbox, the native WireGuard
 * engine, and OpenVPN3 in an isolated :openvpn process). Each engine kept its
 * own method shapes, state enums and diagnostics — correct, but it meant
 * every cross-engine concern (validation, phase reporting, capability
 * discovery, future engine registration) had to be hand-wired per engine.
 *
 * This contract makes those cross-engine concerns FIRST-CLASS and pure:
 *  - [EngineContract] is the interface every engine adapter implements
 *    (validate / currentPhase / capabilities / diagnostics);
 *  - [EngineCapabilities] is the capability model the prompt asks for
 *    (TUN ownership model, protocol coverage, cancel-during-start,
 *    bounded-disconnect, reconnect bound);
 *  - [EngineRegistry] is capability discovery + registration — a future
 *    engine (e.g. the planned flag-gated Xray-core adapter, see
 *    CompatibilityMatrix.ENGINE_AVAILABILITY) registers itself and is
 *    immediately discoverable;
 *  - [EngineValidator] is the ONE validation implementation, delegating to
 *    the real parsers — adapters inherit it via the interface default, so
 *    import validation, error text and wrong-engine routing cannot drift
 *    between engines.
 *
 * Zero-regression design: this file adds NO behavior to the running engines.
 * The app-side adapters delegate (state flows are read, validation is routed
 * to the same parsers SmartImport already uses). connect/disconnect remain
 * owned by ConnectionCoordinator + the services — the contract reports and
 * validates, it does not re-route the TUN.
 */

/** Stable engine identities. [bundled] mirrors CompatibilityMatrix.ENGINE_AVAILABILITY. */
enum class EngineId(val displayName: String, val bundled: Boolean) {
    SINGBOX("sing-box (libbox)", true),
    WIREGUARD("native WireGuard engine", true),
    OPENVPN("OpenVPN3 engine (:openvpn process)", true),
    // v2fly-core is not bundled; sing-box handles VLESS/VMess/Trojan/Shadowsocks directly.
    V2FLY("v2fly-core (not bundled — use sing-box)", false),
    // Vendored tunnel cores (libaether.so + libpsiphon-tunnel-core.so),
    // executed lazily as isolated child processes with traffic routed through sing-box TUN.
    AETHER("Aether tunnel core (vendored)", true),
    PSIPHON("Psiphon transport via Aether (vendored)", true),
    TOR("Tor / Arti transport via Aether", true),
}

/** How an engine owns its TUN — exactly one model per engine, no shared ownership. */
enum class TunModel {
    /** libbox owns the TUN fd inside the shared OtaredVpnService. */
    LIBBOX_SHARED_TUN,
    /** The engine drives its own dedicated VpnService (native WireGuard GoBackend). */
    DEDICATED_SERVICE_TUN,
    /** The engine runs in an isolated remote process that owns its own TUN (:openvpn). */
    REMOTE_PROCESS_TUN,
}

/**
 * Capability model for one engine. Populated by the adapter from REAL,
 * verified properties of that engine — no aspirational flags.
 */
data class EngineCapabilities(
    val id: EngineId,
    val available: Boolean,
    val tunModel: TunModel,
    /** Protocol/config families the engine can run (ConfigType for the sing-box family). */
    val protocols: Set<ConfigType>,
    /** Import formats accepted for this engine. */
    val importFormats: List<String>,
    /** True when a start in flight can be cancelled (v124 generation-bump contract). */
    val cancelDuringStart: Boolean,
    /** True when teardown is bounded by design (v124 bounded close). */
    val boundedDisconnect: Boolean,
    /** Upper bound of automatic reconnect attempts (bounded policy, v125 jittered backoff). */
    val reconnectAttempts: Int,
    val notes: String = "",
)

/** Result of validating a configuration for a given engine. */
sealed interface ValidationOutcome {
    data class Valid(
        val engine: EngineId,
        val protocol: String,
        val warnings: List<String> = emptyList(),
    ) : ValidationOutcome

    data class Invalid(
        /** Actionable reason — safe to show; never contains credentials. */
        val reason: String,
        /** Recovery guidance — what the user should do instead. */
        val hint: String = "",
    ) : ValidationOutcome
}

/**
 * The unified engine contract. [validate] defaults to [EngineValidator] so
 * every adapter shares one tested routing/validation path; adapters may
 * override only with a genuine engine-specific need.
 */
interface EngineContract {
    val capabilities: EngineCapabilities

    fun validate(configText: String): ValidationOutcome =
        EngineValidator.validate(capabilities.id, configText)

    /** Current lifecycle phase mapped onto the shared [ConnectionPhase] model. */
    fun currentPhase(): ConnectionPhase

    /** Redacted diagnostic snapshot (last steps); default: none available. */
    fun diagnosticsSnapshot(): List<String> = emptyList()
}

/** Capability discovery + registration for engines. */
object EngineRegistry {
    private val engines = LinkedHashMap<EngineId, EngineContract>()

    /** Registers (or replaces) the adapter for its capability id. */
    fun register(engine: EngineContract) {
        engines[engine.capabilities.id] = engine
    }

    fun all(): List<EngineContract> = engines.values.toList()

    fun byId(id: EngineId): EngineContract? = engines[id]

    fun count(): Int = engines.size

    /** Test hook — production code never clears the registry. */
    fun clear() = engines.clear()
}

/**
 * The single validation implementation for every engine. All branches wrap
 * the REAL parsers (the same ones SmartImport routes through), so validation
 * here matches what an actual import will do — no parallel truth.
 */
object EngineValidator {

    private const val FORMAT_HINT =
        "supported: share links (vless/vmess/trojan/ss/hysteria2/tuic/anytls), " +
            "sing-box JSON, Xray JSON, wg-quick conf, self-contained .ovpn"

    fun validate(engine: EngineId, configText: String): ValidationOutcome {
        if (configText.isBlank()) {
            return ValidationOutcome.Invalid("configuration is empty", "import or paste a configuration first")
        }
        return when (engine) {
            EngineId.V2FLY -> ValidationOutcome.Invalid(
                "v2fly-core is not bundled in this build",
                "use sing-box for VLESS, VMess, Trojan, and Shadowsocks profiles",
            )
            EngineId.AETHER, EngineId.PSIPHON, EngineId.TOR -> ValidationOutcome.Invalid(
                "this tunnel core / transport serves a local SOCKS5 listener rather than importing proxy links",
                "enable and select it in Engine Management",
            )
            EngineId.SINGBOX -> validateForSingbox(configText)
            EngineId.WIREGUARD -> runCatching { WireguardConfParser.parse(configText) }.fold(
                onSuccess = { ValidationOutcome.Valid(EngineId.WIREGUARD, "WireGuard") },
                onFailure = {
                    ValidationOutcome.Invalid(
                        it.message ?: "invalid wg-quick configuration",
                        "check PrivateKey/PublicKey/Endpoint/AllowedIPs",
                    )
                },
            )
            EngineId.OPENVPN -> runCatching { OpenVpnConfParser.parse(configText) }.fold(
                onSuccess = { parsed ->
                    ValidationOutcome.Valid(EngineId.OPENVPN, "OpenVPN (${parsed.host}:${parsed.port})")
                },
                onFailure = {
                    ValidationOutcome.Invalid(
                        it.message ?: "invalid OpenVPN configuration",
                        "a self-contained .ovpn with a remote host:port is required",
                    )
                },
            )
        }
    }

    private fun validateForSingbox(text: String): ValidationOutcome {
        val sniff = ConfigSniffer.sniff(text)
        return when (sniff.kind) {
            ConfigSniffer.Kind.UNKNOWN ->
                ValidationOutcome.Invalid("unrecognized configuration format", FORMAT_HINT)
            ConfigSniffer.Kind.WIREGUARD_CONF -> ValidationOutcome.Invalid(
                "this payload is a wg-quick configuration",
                "the WIREGUARD engine owns it — connect it as a WireGuard tunnel",
            )
            ConfigSniffer.Kind.OPENVPN_CONF -> ValidationOutcome.Invalid(
                "this payload is an OpenVPN profile",
                "the OPENVPN engine owns it — import it as an .ovpn profile",
            )
            ConfigSniffer.Kind.SHARE_LINK, ConfigSniffer.Kind.LINK_LIST ->
                runCatching { LinkParser.parseMany(text) }.fold(
                    onSuccess = { configs ->
                        if (configs.isEmpty()) {
                            ValidationOutcome.Invalid("no importable link found", FORMAT_HINT)
                        } else {
                            ValidationOutcome.Valid(EngineId.SINGBOX, configs.first().type.displayName)
                        }
                    },
                    onFailure = {
                        ValidationOutcome.Invalid(it.message ?: "unparseable share link", FORMAT_HINT)
                    },
                )
            ConfigSniffer.Kind.JSON_CONFIG ->
                runCatching {
                    val xray = runCatching { XrayJsonParser.parse(text) }.getOrDefault(emptyList())
                    if (xray.isNotEmpty()) xray else JsonConfigParser.parse(text)
                }.fold(
                    onSuccess = { configs ->
                        if (configs.isEmpty()) {
                            ValidationOutcome.Invalid(
                                "no importable outbound found in the JSON document", FORMAT_HINT,
                            )
                        } else {
                            ValidationOutcome.Valid(EngineId.SINGBOX, configs.first().type.displayName)
                        }
                    },
                    onFailure = {
                        ValidationOutcome.Invalid(it.message ?: "malformed JSON configuration", FORMAT_HINT)
                    },
                )
            ConfigSniffer.Kind.CLASH_YAML ->
                runCatching { ClashYamlParser.parse(text) }.fold(
                    onSuccess = { result ->
                        if (result.configs.isEmpty()) {
                            ValidationOutcome.Invalid(
                                result.skipped.firstOrNull() ?: "no importable proxy found in Clash YAML",
                                FORMAT_HINT,
                            )
                        } else {
                            ValidationOutcome.Valid(EngineId.SINGBOX, result.configs.first().type.displayName)
                        }
                    },
                    onFailure = {
                        ValidationOutcome.Invalid(it.message ?: "malformed Clash YAML configuration", FORMAT_HINT)
                    },
                )
        }
    }
}

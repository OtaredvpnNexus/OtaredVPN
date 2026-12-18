package io.otared.core.engine

/**
 * The availability table the bundled engines answer from. One row per
 * EngineId: `available` mirrors [EngineId.bundled] (the catalog's runtime
 * probes refine it live; this table is the static floor).
 */
object CompatibilityMatrix {

    data class EngineAvailability(val id: String, val available: Boolean)

    val ENGINE_AVAILABILITY: List<EngineAvailability> = EngineId.entries.map {
        EngineAvailability(
            id = it.name.lowercase(), // singbox / wireguard / openvpn / xray / aether / psiphon
            available = it.bundled,
        )
    }
}

package io.otared.vpn.data

import kotlinx.serialization.Serializable

/**
 * A WireGuard tunnel profile: a wg-quick configuration as imported or typed
 * by the user, kept verbatim. The engine parses it with the core
 * [io.otared.core.parser.WireguardConfParser]; only the id and name are
 * structured — everything protocol-relevant lives in [configText].
 */
@Serializable
data class WgTunnel(
    val id: Long,
    var name: String,
    var configText: String,
)

package io.otared.vpn.data

import kotlinx.serialization.Serializable

/**
 * An imported OpenVPN (.ovpn) profile. The raw provider text is kept verbatim
 * for the OpenVPN3 engine ([io.otared.vpn.engine.OpenVpnEngine] builds the
 * ovpn3-minimal variant from it); host/port/proto are the parsed coordinates
 * used by the precheck probes, diagnostics and the engine log.
 */
@Serializable
data class OvpnProfile(
    val id: Long,
    var name: String,
    var configText: String,
    var host: String,
    var port: Int,
    var proto: String, // udp | tcp (lowercase)
    var needsUserPass: Boolean = false, // profile declares auth-user-pass
)

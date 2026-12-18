package io.otared.core.engine

/**
 * v135: engine-ownership router (recovered — the recycle between sessions lost
 * the object; [io.otared.vpn.engine.EngineAdaptersTest] still pins its contract).
 *
 * The contract layer and the coordinator must agree on who owns what: explicit
 * native-conf flags win (a pasted [Interface] block is WireGuard's, a pasted
 * .ovpn body is OpenVPN's, no matter what scheme string came along), then the
 * scheme hint is mapped, and everything else — share links, JSON configs,
 * unknown payloads — belongs to the direct sing-box path.
 */
object EngineSelector {

    /** Returns the owning engine's id NAME (e.g. "WIREGUARD") for the routing decision. */
    fun engineFor(schemeHint: String?, isWireguardConf: Boolean, isOpenVpnConf: Boolean): String {
        if (isWireguardConf) return EngineId.WIREGUARD.name
        if (isOpenVpnConf) return EngineId.OPENVPN.name
        return when (schemeHint?.trim()?.lowercase()) {
            "wireguard", "wg" -> EngineId.WIREGUARD.name
            "openvpn", "ovpn" -> EngineId.OPENVPN.name
            // vless / vmess / trojan / ss / ssr / hysteria / hy2 / tuic / socks /
            // http / singbox / json — and anything unrecognised — ride the
            // SINGBOX engine (the direct libbox path).
            else -> EngineId.SINGBOX.name
        }
    }
}

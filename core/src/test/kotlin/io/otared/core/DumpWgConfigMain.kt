package io.otared.core

import io.otared.core.builder.EngineSettings
import io.otared.core.builder.SingBoxConfigBuilder
import io.otared.core.parser.WireguardConfParser
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject

/** Prints the exact sing-box JSON the app builds for a log-identical WG conf. */
fun main() {
    val conf = """
        [Interface]
        Address = 10.7.0.2/32
        PrivateKey = ODBkOGJhZjA4OGQ4YmFmMDhkOGJhZjA4OGQ4YmFmMDg=

        [Peer]
        Endpoint = s107dl.andromobile.online:443
        PublicKey = NDU3YmI4ZDQ0NTdiYjhkNDQ1N2JiOGQ0NDU3YmI4ZDQ=
        AllowedIPs = 0.0.0.0/0
    """.trimIndent()
    val parsed = WireguardConfParser.parse(conf)
    val wg = parsed.proxy as io.otared.core.model.ProxyConfig.Wireguard
    wg.peerEndpoint = "81.28.254.107:443" // v92 injection as the engine does
    val json = SingBoxConfigBuilder.build(
        parsed,
        EngineSettings(
            mtu = EngineSettings.effectiveMtu(isWireguard = true, tunMtuSetting = 9000),
            coreLogFile = "/data/data/io.otared.vpn/files/core.log",
            tunStack = "mixed",
            clashApiEnabled = true,
        ),
    )
    val pretty = Json { prettyPrint = true }.encodeToString(JsonObject.serializer(), json)
    println("LEN=${json.toString().length}")
    println(pretty)
}

package io.otared.core.testutil

import io.otared.core.builder.EngineSettings
import io.otared.core.builder.SingBoxConfigBuilder
import io.otared.core.parser.LinkParser
import io.otared.core.parser.WireguardConfParser
import java.io.File

/**
 * CLI: generates sing-box configs from representative sample links of every
 * supported protocol, so `sing-box check` can validate the builder output
 * against the real engine (v1.14.4).
 *
 * Usage: SampleConfigGenerator <output-dir>
 */
fun main(args: Array<String>) {
    val outDir = File(args.firstOrNull() ?: "sample-configs").apply { mkdirs() }

    val samples: Map<String, String> = mapOf(
        "vless-tcp" to "vless://01234567-89ab-cdef-0123-456789abcdef@198.51.100.10:443?encryption=none#VLESS-TCP",
        "vless-reality" to "vless://01234567-89ab-cdef-0123-456789abcdef@198.51.100.11:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=T9U8sF0J1cS2q3Xk4lZ5v6W7y8A9b0C1d2E3f4G5h6I&sid=ab12&flow=xtls-rprx-vision&type=tcp#VLESS-REALITY",
        "vless-ws-tls" to "vless://01234567-89ab-cdef-0123-456789abcdef@198.51.100.12:443?type=ws&security=tls&path=%2Fws&host=cdn.example.com&sni=cdn.example.com&fp=chrome#VLESS-WS-TLS",
        "vless-grpc" to "vless://01234567-89ab-cdef-0123-456789abcdef@198.51.100.13:443?type=grpc&serviceName=grpc-svc&security=tls&sni=grpc.example.com#VLESS-GRPC",
        "vmess-ws" to "vmess://" + java.util.Base64.getEncoder().encodeToString(
            ("{\"v\":\"2\",\"ps\":\"VMESS-WS\",\"add\":\"198.51.100.14\",\"port\":\"8080\",\"id\":\"01234567-89ab-cdef-0123-456789abcdef\",\"aid\":\"0\",\"scy\":\"auto\",\"net\":\"ws\",\"host\":\"\",\"path\":\"/vws\",\"tls\":\"\",\"fp\":\"\"}").toByteArray()
        ),
        "vmess-tls-tcp" to "vmess://" + java.util.Base64.getEncoder().encodeToString(
            ("{\"v\":\"2\",\"ps\":\"VMESS-TLS\",\"add\":\"198.51.100.15\",\"port\":\"443\",\"id\":\"01234567-89ab-cdef-0123-456789abcdef\",\"aid\":\"0\",\"scy\":\"auto\",\"net\":\"tcp\",\"host\":\"\",\"path\":\"\",\"tls\":\"tls\",\"sni\":\"vm.example.com\",\"fp\":\"chrome\"}").toByteArray()
        ),
        "trojan-ws" to "trojan://trojan-pass@198.51.100.16:443?security=tls&sni=tr.example.com&type=ws&path=%2Ftrj&host=tr.example.com#TROJAN-WS",
        "trojan-tcp" to "trojan://trojan-pass@198.51.100.17:443?security=tls&sni=tr2.example.com#TROJAN-TCP",
        "ss-gcm" to "ss://aes-256-gcm:sspass@198.51.100.18:8388#SS-GCM",
        "ss-obfs" to "ss://aes-256-gcm:sspass@198.51.100.19:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com#SS-OBFS",
        "socks5" to "socks5://user:pass@198.51.100.20:1080#SOCKS5",
        "http" to "http://admin:secret@198.51.100.21:8080#HTTP",
        "hysteria2" to "hysteria2://hy2pass@198.51.100.22:36712?sni=hy.example.com&obfs=salamander&obfs-password=obfspw&up=50&down=200#HYSTERIA2",
        "tuic" to "tuic://01234567-89ab-cdef-0123-456789abcdef:tuicpass@198.51.100.23:443?congestion_control=bbr&alpn=h3&sni=tuic.example.com#TUIC",
    )

    val settings = EngineSettings(clashApiEnabled = false)
    for ((name, link) in samples) {
        val config = SingBoxConfigBuilder.build(LinkParser.parse(link), settings)
        File(outDir, "$name.json").writeText(config.toString())
        println("WROTE $name")
    }

    // WireGuard via wg-quick conf
    val wgConf = """
        [Interface]
        PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
        Address = 10.2.0.2/32
        MTU = 1420

        [Peer]
        PublicKey = 9lRWJ0tZHcAP4TnG+YhvJHz56fS1u0Z0vBqTf2F8m1E=
        Endpoint = 198.51.100.24:51820
        AllowedIPs = 0.0.0.0/0, ::/0
    """.trimIndent()
    val wgConfig = SingBoxConfigBuilder.build(WireguardConfParser.parse(wgConf), settings)
    File(outDir, "wireguard.json").writeText(wgConfig.toString())
    println("WROTE wireguard")
    println("DONE -> ${outDir.absolutePath}")
}

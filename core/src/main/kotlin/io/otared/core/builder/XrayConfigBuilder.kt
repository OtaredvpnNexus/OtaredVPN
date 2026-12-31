package io.otared.core.builder

import io.otared.core.model.ConfigType
import io.otared.core.model.ProxyConfig
import io.otared.core.model.Security
import io.otared.core.model.ServerConfig
import io.otared.core.model.Transport
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject

/**
 * Pure-JVM Xray-core 26.x JSON config builder for Android's bundled libxray.so (arm64-v8a).
 * Enables native XHTTP / SplitHTTP on Android via Auto Core Selection without touching
 * existing sing-box, WireGuard, or OpenVPN engines.
 */
object XrayConfigBuilder {

    fun buildForLocalSocks(
        config: ServerConfig,
        socksPort: Int,
        remoteDns: String = "1.1.1.1",
        directDns: String = "223.5.5.5",
        blockQuic: Boolean = false,
    ): String {
        val root = buildJsonObject {
            putJsonObject("log") { put("loglevel", "warning") }
            putJsonObject("dns") {
                put("servers", buildJsonArray {
                    add(JsonPrimitive(remoteDns.ifBlank { "1.1.1.1" }))
                    add(JsonPrimitive(directDns.ifBlank { "223.5.5.5" }))
                })
            }
            put("inbounds", buildJsonArray {
                add(buildJsonObject {
                    put("tag", "socks-in")
                    put("listen", "127.0.0.1")
                    put("port", socksPort)
                    put("protocol", "socks")
                    putJsonObject("settings") { put("udp", true) }
                })
            })
            put("outbounds", buildJsonArray {
                add(buildOutbound(config))
                add(buildJsonObject {
                    put("tag", "direct")
                    put("protocol", "freedom")
                })
                add(buildJsonObject {
                    put("tag", "block")
                    put("protocol", "blackhole")
                })
            })
            putJsonObject("routing") {
                put("domainStrategy", "IPIfNonMatch")
                put("rules", buildJsonArray {
                    if (blockQuic) {
                        add(buildJsonObject {
                            put("type", "field")
                            put("network", "udp")
                            put("port", "443")
                            put("outboundTag", "block")
                        })
                    }
                })
            }
        }
        return root.toString()
    }

    private fun buildOutbound(config: ServerConfig) = buildJsonObject {
        put("tag", "proxy")
        when (val p = config.proxy) {
            is ProxyConfig.Vless -> {
                put("protocol", "vless")
                // Xray-core 26.x flat VLESS settings schema
                putJsonObject("settings") {
                    put("address", config.server)
                    put("port", config.port)
                    put("id", p.uuid)
                    put("encryption", p.encryption?.ifBlank { "none" } ?: "none")
                    if (!p.flow.isNullOrBlank()) put("flow", p.flow)
                }
            }
            is ProxyConfig.Vmess -> {
                put("protocol", "vmess")
                putJsonObject("settings") {
                    put("vnext", buildJsonArray {
                        add(buildJsonObject {
                            put("address", config.server)
                            put("port", config.port)
                            put("users", buildJsonArray {
                                add(buildJsonObject {
                                    put("id", p.uuid)
                                    put("alterId", p.alterId)
                                    put("security", p.security)
                                })
                            })
                        })
                    })
                }
            }
            is ProxyConfig.Trojan -> {
                put("protocol", "trojan")
                putJsonObject("settings") {
                    put("servers", buildJsonArray {
                        add(buildJsonObject {
                            put("address", config.server)
                            put("port", config.port)
                            put("password", p.password)
                        })
                    })
                }
            }
            is ProxyConfig.Shadowsocks -> {
                put("protocol", "shadowsocks")
                putJsonObject("settings") {
                    put("servers", buildJsonArray {
                        add(buildJsonObject {
                            put("address", config.server)
                            put("port", config.port)
                            put("method", p.method)
                            put("password", p.password)
                        })
                    })
                }
            }
            else -> throw IllegalArgumentException("Unsupported protocol for Xray-core: ${config.type}")
        }

        val s = config.stream
        val net = when (s.transport) {
            Transport.WS -> "ws"
            Transport.GRPC -> "grpc"
            Transport.HTTPUPGRADE -> "httpupgrade"
            Transport.XHTTP -> "xhttp"
            Transport.H2 -> "h2"
            Transport.TCP -> "raw"
        }
        putJsonObject("streamSettings") {
            put("network", net)
            put("security", when (s.security) {
                Security.TLS -> "tls"
                Security.REALITY -> "reality"
                Security.NONE -> "none"
            })
            if (s.security == Security.TLS) {
                putJsonObject("tlsSettings") {
                    put("serverName", s.sni?.ifBlank { config.server } ?: config.server)
                    put("allowInsecure", s.allowInsecure)
                    if (!s.fingerprint.isNullOrBlank()) put("fingerprint", s.fingerprint)
                    if (!s.alpn.isNullOrEmpty()) put("alpn", JsonArray(s.alpn!!.map { JsonPrimitive(it) }))
                }
            } else if (s.security == Security.REALITY) {
                putJsonObject("realitySettings") {
                    put("serverName", s.sni?.ifBlank { config.server } ?: config.server)
                    put("fingerprint", s.fingerprint?.ifBlank { "chrome" } ?: "chrome")
                    put("publicKey", s.realityPublicKey.orEmpty())
                    put("shortId", s.realityShortId.orEmpty())
                    put("spiderX", s.spiderX?.ifBlank { "/" } ?: "/")
                }
            }
            when (s.transport) {
                Transport.XHTTP -> putJsonObject("xhttpSettings") {
                    put("path", s.wsPath?.ifBlank { "/" } ?: "/")
                    put("mode", s.xhttpMode?.ifBlank { "auto" } ?: "auto")
                    if (!s.wsHost.isNullOrBlank()) put("host", s.wsHost)
                }
                Transport.WS -> putJsonObject("wsSettings") {
                    put("path", s.wsPath?.ifBlank { "/" } ?: "/")
                    if (!s.wsHost.isNullOrBlank()) put("host", s.wsHost)
                }
                Transport.HTTPUPGRADE -> putJsonObject("httpupgradeSettings") {
                    put("path", s.wsPath?.ifBlank { "/" } ?: "/")
                    if (!s.wsHost.isNullOrBlank()) put("host", s.wsHost)
                }
                Transport.GRPC -> putJsonObject("grpcSettings") {
                    put("serviceName", s.grpcServiceName.orEmpty())
                    put("multiMode", s.grpcMultiMode)
                }
                else -> Unit
            }
        }
    }
}

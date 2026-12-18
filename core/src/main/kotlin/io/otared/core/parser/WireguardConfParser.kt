package io.otared.core.parser

import io.otared.core.model.ConfigType
import io.otared.core.model.ProxyConfig
import io.otared.core.model.Security
import io.otared.core.model.ServerConfig
import io.otared.core.model.StreamSettings
import io.otared.core.util.B64
import java.util.Base64

/** Structured summary of a wg-quick conf for validation and UI display. */
data class WgConfSummary(
    val privateKeyPresent: Boolean,
    val publicKey: String,
    val endpoint: String,
    val addresses: List<String>,
    val dns: List<String>,
    val allowedIps: List<String>,
    val mtu: Int,
    val persistentKeepalive: Int?,
    val hasPreSharedKey: Boolean,
)

/** Parses wg-quick style .conf files into a WireGuard ServerConfig. */
object WireguardConfParser {

    private fun validKey(value: String): Boolean =
        value.length == 44 && value.endsWith("=") &&
            value.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '+' || it == '/' || it == '=' }

    fun parse(text: String): ServerConfig {
        var privateKey: String? = null
        var address: List<String> = emptyList()
        var mtu = 1420
        var listenPort = 0
        var peerPublicKey: String? = null
        var peerEndpoint: String? = null
        var preSharedKey: String? = null
        var allowedIps: List<String> = emptyList()
        var reserved: List<Int> = emptyList()
        // v143 RESTORATION (strict OVPN/WG prompt): the sandbox recycle
        // reverted the parser's capture of the model's v98/v2.6.0/v2.9.19
        // fields — AllowedIPs, wg-quick DNS=, PersistentKeepalive and the
        // AmneziaWG obfuscation parameters were parsed and then DROPPED, so
        // imported confs lost split-tunnel routing, the resolver replacement
        // and the honest AmneziaWG import failure. The tests pin all four
        // contracts; restore the capture + pass-through.
        var dnsServers: List<String> = emptyList()
        var persistentKeepalive: Int? = null
        var amneziaJc: Int? = null
        var amneziaJmin: Int? = null
        var amneziaJmax: Int? = null
        var amneziaS1: Int? = null
        var amneziaS2: Int? = null
        var amneziaH1: Int? = null
        var amneziaH2: Int? = null
        var amneziaH3: Int? = null
        var amneziaH4: Int? = null

        var section = ""
        val normalized = ConfigSniffer.normalize(text)
        normalized.lineSequence().forEach { rawLine ->
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) return@forEach
            if (line.startsWith("[")) {
                section = line.substringAfter('[').substringBefore(']').trim().uppercase()
                return@forEach
            }
            val eq = line.indexOf('=')
            if (eq <= 0) return@forEach
            val key = line.substring(0, eq).trim().uppercase()
            val value = line.substring(eq + 1).trim()
            when (section) {
                "INTERFACE" -> when (key) {
                    "PRIVATEKEY" -> privateKey = value
                    "ADDRESS" -> address = value.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                    "MTU" -> mtu = value.toIntOrNull() ?: 1420
                    "LISTENPORT" -> listenPort = value.toIntOrNull() ?: 0
                    "DNS" -> dnsServers = value.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                    "JC" -> amneziaJc = value.toIntOrNull()
                    "JMIN" -> amneziaJmin = value.toIntOrNull()
                    "JMAX" -> amneziaJmax = value.toIntOrNull()
                    "S1" -> amneziaS1 = value.toIntOrNull()
                    "S2" -> amneziaS2 = value.toIntOrNull()
                    "H1" -> amneziaH1 = value.toIntOrNull()
                    "H2" -> amneziaH2 = value.toIntOrNull()
                    "H3" -> amneziaH3 = value.toIntOrNull()
                    "H4" -> amneziaH4 = value.toIntOrNull()
                }
                "PEER" -> when (key) {
                    "PUBLICKEY" -> peerPublicKey = value
                    "ENDPOINT" -> peerEndpoint = value
                    "PRESHAREDKEY" -> preSharedKey = value
                    "ALLOWEDIPS" -> allowedIps = value.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                    "PERSISTENTKEEPALIVE" -> persistentKeepalive = value.toIntOrNull()
                    // Non-standard: sing-box clients often carry reserved=[1,2,3]
                    "RESERVED" -> reserved = value.trim('[', ']', ' ').split(',')
                        .mapNotNull { it.trim().toIntOrNull() }
                }
            }
        }

        if (privateKey.isNullOrBlank()) throw ParseException("WireGuard conf missing [Interface] PrivateKey")
        if (peerPublicKey.isNullOrBlank()) throw ParseException("WireGuard conf missing [Peer] PublicKey")
        if (address.isEmpty()) throw ParseException("WireGuard conf missing [Interface] Address")
        if (peerEndpoint.isNullOrBlank()) throw ParseException("WireGuard conf missing [Peer] Endpoint")
        if (!validKey(privateKey!!)) throw ParseException("WireGuard PrivateKey is not a valid 44-char base64 key")
        if (!validKey(peerPublicKey!!)) throw ParseException("WireGuard peer PublicKey is not a valid 44-char base64 key")

        // Endpoint may be host:port or an IPv6 literal [2001:db8::1]:51820.
        val endpoint = peerEndpoint!!.trim()
        val (host, port) = if (endpoint.startsWith("[")) {
            val close = endpoint.indexOf(']')
            if (close < 0) throw ParseException("WireGuard Endpoint IPv6 literal missing ']'")
            val hostPart = endpoint.substring(1, close)
            val portPart = endpoint.substring(close + 1).removePrefix(":")
            hostPart to (portPart.toIntOrNull() ?: throw ParseException("WireGuard Endpoint port invalid"))
        } else {
            val idx = endpoint.lastIndexOf(':')
            if (idx <= 0 || idx == endpoint.length - 1) throw ParseException("WireGuard Endpoint must be host:port")
            endpoint.substring(0, idx) to (endpoint.substring(idx + 1).toIntOrNull()
                ?: throw ParseException("WireGuard Endpoint port invalid"))
        }

        return ServerConfig(
            ConfigType.WIREGUARD,
            server = host,
            port = port,
            proxy = ProxyConfig.Wireguard(
                privateKey = privateKey!!,
                peerPublicKey = peerPublicKey!!,
                peerEndpoint = endpoint,
                addresses = address,
                reserved = reserved,
                preSharedKey = preSharedKey,
                mtu = mtu,
                localPort = listenPort,
                allowedIps = allowedIps,
                persistentKeepalive = persistentKeepalive ?: 0,
                dnsServers = dnsServers,
                amneziaJc = amneziaJc,
                amneziaJmin = amneziaJmin,
                amneziaJmax = amneziaJmax,
                amneziaS1 = amneziaS1,
                amneziaS2 = amneziaS2,
                amneziaH1 = amneziaH1,
                amneziaH2 = amneziaH2,
                amneziaH3 = amneziaH3,
                amneziaH4 = amneziaH4,
            ),
            stream = StreamSettings(security = Security.NONE),
            tag = "WireGuard",
        )
    }

    /**
     * Validates a wg-quick conf and returns a display summary WITHOUT exposing
     * the private key. Accepts all standard fields: PrivateKey, Address, DNS,
     * ListenPort, MTU, Peer PublicKey, PresharedKey, AllowedIPs, Endpoint,
     * PersistentKeepalive.
     */
    fun summarize(text: String): WgConfSummary {
        var privateKeyPresent = false
        var publicKey = ""
        var endpoint = ""
        var addresses = emptyList<String>()
        var dns = emptyList<String>()
        var allowedIps = emptyList<String>()
        var mtu = 1420
        var keepalive: Int? = null
        var hasPsk = false
        var inPeer = false
        text.lineSequence().forEach { rawLine ->
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) return@forEach
            if (line.startsWith("[")) {
                inPeer = line.substringAfter('[').substringBefore(']').trim().uppercase() == "PEER"
                return@forEach
            }
            val eq = line.indexOf('=')
            if (eq <= 0) return@forEach
            val key = line.substring(0, eq).trim().uppercase()
            val value = line.substring(eq + 1).trim()
            when (key) {
                "PRIVATEKEY" -> if (value.isNotBlank()) privateKeyPresent = true
                "ADDRESS" -> addresses = value.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                "DNS" -> dns = value.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                "MTU" -> mtu = value.toIntOrNull() ?: 1420
                "PUBLICKEY" -> if (inPeer && value.isNotBlank()) publicKey = value
                "ENDPOINT" -> if (inPeer) endpoint = value
                "ALLOWEDIPS" -> if (inPeer) allowedIps = value.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                "PRESHAREDKEY" -> if (inPeer) hasPsk = value.isNotBlank()
                "PERSISTENTKEEPALIVE" -> if (inPeer) keepalive = value.toIntOrNull()
            }
        }
        return WgConfSummary(
            privateKeyPresent = privateKeyPresent,
            publicKey = publicKey,
            endpoint = endpoint,
            addresses = addresses,
            dns = dns,
            allowedIps = allowedIps,
            mtu = mtu,
            persistentKeepalive = keepalive,
            hasPreSharedKey = hasPsk,
        )
    }

    /** Detects whether text looks like a wg-quick conf (BOM/CRLF tolerant). */
    fun looksLikeConf(text: String): Boolean {
        val t = ConfigSniffer.normalize(text).trim().uppercase()
        return t.contains("[INTERFACE]") && t.contains("PRIVATEKEY")
    }

    /** Decodes sing-box reserved array from base64 if a link carries it. */
    fun reservedFromBase64(b64: String): List<Int>? = try {
        val bytes = Base64.getDecoder().decode(b64.replace('-', '+').replace('_', '/') + "===".take((4 - b64.length % 4) % 4))
        bytes.map { it.toInt() and 0xFF }
    } catch (_: Exception) {
        null
    }
}

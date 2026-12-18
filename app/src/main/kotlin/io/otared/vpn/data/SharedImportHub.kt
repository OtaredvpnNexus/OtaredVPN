package io.otared.vpn.data

import io.otared.core.parser.ConfigSniffer
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/**
 * Handoff point for configurations arriving from OUTSIDE the app
 * (ACTION_SEND share text, ACTION_VIEW ss:// vmess:// … links — see
 * MainActivity.consumeImportIntent). The intent carries no parseable
 * structure, so the hub only classifies the payload with the core sniffer
 * and publishes it; each screen (Servers / WireGuard / OpenVPN) collects
 * [pending] and consumes what belongs to its protocol. No parsing here —
 * just routing.
 */
object SharedImportHub {

    /** One pending shared payload: classified, not parsed, not persisted. */
    data class SharedImport(
        val kind: ConfigSniffer.Kind,
        val text: String,
        val source: String? = null, // provenance of the offer, e.g. "SHARE"
    )

    private val _pending = MutableStateFlow<SharedImport?>(null)

    /** The payload awaiting import; null when nothing is pending. */
    val pending: StateFlow<SharedImport?> = _pending

    /**
     * Publishes a shared payload. Classifies it ONCE here so every consumer
     * sees the same kind; unknown/blank content is dropped — there is no
     * screen that could ever consume it.
     */
    fun offer(text: String, source: String? = null) {
        val clean = text.trim()
        if (clean.isEmpty()) return
        val kind = runCatching { ConfigSniffer.sniff(clean).kind }
            .getOrDefault(ConfigSniffer.Kind.UNKNOWN)
        if (kind == ConfigSniffer.Kind.UNKNOWN) return
        _pending.value = SharedImport(kind = kind, text = clean, source = source)
    }

    /** Acknowledges the pending payload — the consuming screen took ownership. */
    fun consume() {
        _pending.value = null
    }
}

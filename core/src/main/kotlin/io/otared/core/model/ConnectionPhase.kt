package io.otared.core.model

/**
 * Full VPN connection lifecycle shared by every engine. Engines map their
 * native events into these phases; the UI must never report CONNECTED before
 * the engine has real proof (handshake / core CONNECTED / interface verified).
 */
enum class ConnectionPhase(val isTransition: Boolean = false) {
    DISCONNECTED,
    PREPARING,
    CONNECTING,
    AUTHENTICATING,
    ESTABLISHING_TUNNEL,
    VERIFYING_CONNECTION,
    CONNECTED,
    RECONNECTING,
    DISCONNECTING,
    ERROR;

    /** True when the tunnel is confirmed operational. */
    val isConnected: Boolean get() = this == CONNECTED
}

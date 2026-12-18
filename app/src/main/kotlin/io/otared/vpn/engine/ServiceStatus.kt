package io.otared.vpn.engine

/** VPN connection lifecycle states exposed to UI. */
enum class ServiceStatus { STOPPED, STARTING, VERIFYING, STARTED, STOPPING, RECONNECTING }

/** Typed alerts used by both service and UI. */
enum class Alert {
    EMPTY_CONFIGURATION,
    START_COMMAND_SERVER,
    CREATE_SERVICE,
    START_SERVICE,
    SERVER_UNREACHABLE,
    REQUEST_LOCATION_PERMISSION,
    REQUEST_VPN_PERMISSION,
}

package io.otared.core

import io.otared.core.net.ConnectionDiagnostics
import org.junit.Assert.assertEquals
import org.junit.Test

class ConnectionDiagnosticsTest {

    @Test
    fun `dns failures are identified`() {
        assertEquals(ConnectionDiagnostics.Reason.DNS_FAILURE, ConnectionDiagnostics.classify("dial tcp: lookup s2t.example: no such host"))
        assertEquals(ConnectionDiagnostics.Reason.DNS_FAILURE, ConnectionDiagnostics.classify("Address resolution failed: unknownhost"))
    }

    @Test
    fun `tls and reality failures are distinguished`() {
        assertEquals(ConnectionDiagnostics.Reason.REALITY_FAILURE, ConnectionDiagnostics.classify("REALITY: processed invalid request"))
        assertEquals(ConnectionDiagnostics.Reason.TLS_FAILURE, ConnectionDiagnostics.classify("tls handshake timeout"))
        assertEquals(ConnectionDiagnostics.Reason.TLS_FAILURE, ConnectionDiagnostics.classify("x509: certificate signed by unknown authority"))
    }

    @Test
    fun `auth failures`() {
        assertEquals(ConnectionDiagnostics.Reason.AUTH_FAILURE, ConnectionDiagnostics.classify("server rejected authentication (401)"))
        assertEquals(ConnectionDiagnostics.Reason.AUTH_FAILURE, ConnectionDiagnostics.classify("trojan: invalid password"))
    }

    @Test
    fun `reachability and timeout`() {
        assertEquals(ConnectionDiagnostics.Reason.SERVER_UNREACHABLE, ConnectionDiagnostics.classify("dial tcp 1.2.3.4:443: connection refused"))
        assertEquals(ConnectionDiagnostics.Reason.TIMEOUT, ConnectionDiagnostics.classify("quic handshake timed out"))
    }

    @Test
    fun `unsupported protocol and transport`() {
        assertEquals(ConnectionDiagnostics.Reason.UNSUPPORTED_PROTOCOL, ConnectionDiagnostics.classify("unknown outbound type: shadowtls-v3"))
        assertEquals(ConnectionDiagnostics.Reason.TRANSPORT_MISMATCH, ConnectionDiagnostics.classify("transport \"xhttp\" is not supported by the sing-box 1.14 core"))
    }

    @Test
    fun `permission and busy states`() {
        assertEquals(ConnectionDiagnostics.Reason.PERMISSION_MISSING, ConnectionDiagnostics.classify("BackendException: VPN_NOT_AUTHORIZED"))
        assertEquals(ConnectionDiagnostics.Reason.TUNNEL_BUSY, ConnectionDiagnostics.classify("tunnel is already running"))
    }

    @Test
    fun `blank and unknown inputs stay unknown`() {
        assertEquals(ConnectionDiagnostics.Reason.UNKNOWN, ConnectionDiagnostics.classify(null))
        assertEquals(ConnectionDiagnostics.Reason.UNKNOWN, ConnectionDiagnostics.classify(""))
        assertEquals(ConnectionDiagnostics.Reason.UNKNOWN, ConnectionDiagnostics.classify("something entirely different happened"))
    }
}

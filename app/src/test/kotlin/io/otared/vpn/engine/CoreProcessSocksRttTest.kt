package io.otared.vpn.engine

import io.otared.vpn.engine.CoreProcessHost
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket

/**
 * v141 AUTO MEASUREMENT — the REAL end-to-end probe ([CoreProcessHost.
 * socksConnectRtt]) against loopback SOCKS5 fixtures. These are REAL socket
 * integration tests on 127.0.0.1 (not success-mocks): the stub speaks the
 * actual SOCKS5 wire protocol, the success case requires the full greeting +
 * CONNECT exchange, and the failure cases prove the bounded honest null.
 */
class CoreProcessSocksRttTest {

    /** Full SOCKS5 stub: greeting ok, CONNECT reply REP=0. */
    private fun socksStub(replyCode: Byte, silentAfterGreeting: Boolean = false): ServerSocket {
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        Thread {
            runCatching {
                server.soTimeout = 4000
                val client = server.accept()
                client.soTimeout = 4000
                // v151 fixture repair: the client's greeting is THREE bytes
                // (RFC 1928: VER + NMETHODS + METHODS = 05 01 00 — exactly what
                // CoreProcessHost.socksConnectRtt sends). A 2-byte buffer left
                // the 3rd byte in the stream, so the next read returned 1 byte
                // (m<10) and the stub closed mid-handshake — the success case
                // could never pass (reproduced standalone with a pure-JVM stub).
                val greeting = ByteArray(3)
                val n = client.getInputStream().read(greeting)
                if (n < 2 || greeting[0] != 0x05.toByte()) {
                    client.close(); return@runCatching
                }
                client.getOutputStream().write(byteArrayOf(0x05, 0x00))
                client.getOutputStream().flush()
                if (silentAfterGreeting) {
                    Thread.sleep(3000) // hold the socket, never answer the CONNECT
                    client.close(); return@runCatching
                }
                val connect = ByteArray(10) // VER CMD RSV ATYP + 4 addr + 2 port
                val m = client.getInputStream().read(connect)
                if (m < 10) { client.close(); return@runCatching }
                client.getOutputStream().write(byteArrayOf(0x05, replyCode, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                client.getOutputStream().flush()
                Thread.sleep(300) // keep the tunnel socket alive for the RTT read
                client.close()
            }
            runCatching { server.close() }
        }.apply { isDaemon = true }.start()
        return server
    }

    @Test
    fun `a real socks dial through the tunnel returns a positive rtt`() {
        val server = socksStub(replyCode = 0x00)
        try {
            // generous budget: under CI load a single attempt can consume its
            // three 1s socket timeouts before the stub thread is scheduled
            val rtt = CoreProcessHost.socksConnectRtt(server.localPort, budgetMs = 12_000)
            assertTrue("a successful CONNECT must yield a measurable RTT, got $rtt", rtt != null && rtt >= 0)
        } finally { server.close() }
    }

    @Test
    fun `a bound-but-silent tunnel is an honest null within the budget`() {
        val server = socksStub(replyCode = 0x00, silentAfterGreeting = true)
        try {
            val t0 = System.currentTimeMillis()
            val rtt = CoreProcessHost.socksConnectRtt(server.localPort, budgetMs = 2500)
            assertNull("no carried dial must NEVER be reported as a measurement", rtt)
            // bounded = budget + at most one in-flight attempt's three timeouts
            assertTrue(
                "the probe must be bounded, took ${System.currentTimeMillis() - t0}ms",
                System.currentTimeMillis() - t0 < 15_000,
            )
        } finally { server.close() }
    }

    @Test
    fun `a socks failure reply (REP != 0) is not a measurement`() {
        val server = socksStub(replyCode = 0x01)
        try {
            assertNull(CoreProcessHost.socksConnectRtt(server.localPort, budgetMs = 4000))
        } finally { server.close() }
    }

    @Test
    fun `no listener at all fails bounded`() {
        val t0 = System.currentTimeMillis()
        assertNull(CoreProcessHost.socksConnectRtt(1, budgetMs = 1200))
        assertTrue(System.currentTimeMillis() - t0 < 5000)
    }

    @Test
    fun `the probe speaks the real socks5 wire greeting`() {
        // capture what the probe actually sends: 05 01 00 (VER, 1 method, no-auth)
        var seen: ByteArray? = null
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        Thread {
            runCatching {
                server.soTimeout = 4000
                val client = server.accept()
                client.soTimeout = 4000
                val greeting = ByteArray(3)
                val n = client.getInputStream().read(greeting)
                seen = greeting.copyOf(n.coerceAtMost(3))
                client.getOutputStream().write(byteArrayOf(0x05, 0x00))
                client.getOutputStream().flush()
                client.getInputStream().read(ByteArray(10))
                client.getOutputStream().write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                client.getOutputStream().flush()
                Thread.sleep(300)
                client.close()
            }
            runCatching { server.close() }
        }.apply { isDaemon = true }.start()
        try {
            assertNull(seen) // nothing yet
            CoreProcessHost.socksConnectRtt(server.localPort, budgetMs = 6000)
            assertTrue(seen != null && seen!!.size >= 3)
            assertTrue(
                "greeting must be 05 01 00",
                seen!![0] == 0x05.toByte() && seen!![1] == 0x01.toByte() && seen!![2] == 0x00.toByte(),
            )
        } finally { server.close() }
    }
}

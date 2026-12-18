package io.otared.vpn.engine

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.ServerSocket

/**
 * v137 CORE EGRESS readiness gate: [CoreProcessHost.socksGreetingAnswers]
 * must demand a REAL SOCKS5 greeting reply — the vendored core binds its
 * listener at once but ANSWERS only once its tunnel is up (connections sit in
 * the backlog with no reply; Otared Multi-Engine SocksAnswers). A bare TCP connect lied:
 * the code136 device log showed warmup=217ms then every egress probe timing
 * out. JVM-pure (plain java.net) — no Android stores involved.
 */
class CoreProcessSocksGreetingTest {

    @Test
    fun `a listener that answers the socks greeting is ready`() {
        ServerSocket(0, 50, java.net.InetAddress.getByName("127.0.0.1")).use { server ->
            // echo the SOCKS5 method-selection reply, then drop the socket
            val acceptor = Thread {
                runCatching {
                    while (!Thread.currentThread().isInterrupted) {
                        val s = server.accept()
                        Thread {
                            runCatching {
                                s.getInputStream().read(ByteArray(3))
                                s.getOutputStream().write(byteArrayOf(0x05, 0x00))
                                s.getOutputStream().flush()
                                s.close()
                            }
                        }.start()
                    }
                }
            }.apply { isDaemon = true; start() }
            try {
                assertTrue(CoreProcessHost.socksGreetingAnswers(server.localPort, timeoutMs = 3_000))
            } finally {
                acceptor.interrupt()
            }
        }
    }

    @Test
    fun `a listener bound but silent (tunnel not up) is NOT ready - the TCP-connect lie is gone`() {
        ServerSocket(0, 50, java.net.InetAddress.getByName("127.0.0.1")).use { server ->
            // accept connections and say NOTHING — the core's pre-tunnel behavior
            val acceptor = Thread {
                runCatching {
                    while (!Thread.currentThread().isInterrupted) {
                        val s = server.accept()
                        Thread { runCatching { Thread.sleep(10_000); s.close() } }.start()
                    }
                }
            }.apply { isDaemon = true; start() }
            try {
                assertFalse(CoreProcessHost.socksGreetingAnswers(server.localPort, timeoutMs = 1_500))
            } finally {
                acceptor.interrupt()
                Thread.interrupted()
            }
        }
    }

    @Test
    fun `no listener at all is not ready`() {
        // grab a free port and release it — nothing listens there
        val port = ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { it.localPort }
        assertFalse(CoreProcessHost.socksGreetingAnswers(port, timeoutMs = 1_000))
    }

    @Test
    fun `a wrong-method reply is not readiness`() {
        ServerSocket(0, 50, java.net.InetAddress.getByName("127.0.0.1")).use { server ->
            val acceptor = Thread {
                runCatching {
                    while (!Thread.currentThread().isInterrupted) {
                        val s = server.accept()
                        Thread {
                            runCatching {
                                s.getInputStream().read(ByteArray(3))
                                s.getOutputStream().write(byteArrayOf(0x00, 0x00)) // not a SOCKS5 reply
                                s.getOutputStream().flush()
                                s.close()
                            }
                        }.start()
                    }
                }
            }.apply { isDaemon = true; start() }
            try {
                assertFalse(CoreProcessHost.socksGreetingAnswers(server.localPort, timeoutMs = 1_500))
            } finally {
                acceptor.interrupt()
            }
        }
    }

    /** Sanity: the greeting bytes we send are the SOCKS5 no-auth hello. */
    @Test
    fun `the probe sends 05 01 00 and reads the reply`() {
        ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { server ->
            var received: ByteArray? = null
            val acceptor = Thread {
                runCatching {
                    val s = server.accept()
                    val buf = ByteArray(3)
                    var n = 0
                    while (n < 3) {
                        val r = s.getInputStream().read(buf, n, 3 - n)
                        if (r < 0) break
                        n += r
                    }
                    received = buf.copyOf(n)
                    s.getOutputStream().write(byteArrayOf(0x05, 0x00))
                    s.getOutputStream().flush()
                    s.close()
                }
            }.apply { isDaemon = true; start() }
            try {
                assertTrue(CoreProcessHost.socksGreetingAnswers(server.localPort, timeoutMs = 3_000))
            } finally {
                acceptor.interrupt()
            }
            assertTrue(byteArrayOf(0x05, 0x01, 0x00).contentEquals(received))
        }
    }

    /** The probe's per-attempt connect must not wedge — Socket timeout bound. */
    @Test
    fun `connect timeout is bounded per attempt`() {
        val port = ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { it.localPort }
        val t0 = System.currentTimeMillis()
        CoreProcessHost.socksGreetingAnswers(port, timeoutMs = 1_100)
        val elapsed = System.currentTimeMillis() - t0
        assertTrue("probe overran its deadline: ${elapsed}ms", elapsed < 6_000)
    }
}

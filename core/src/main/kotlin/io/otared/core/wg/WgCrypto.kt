package io.otared.core.wg

import java.math.BigInteger

/**
 * v87: minimal WireGuard handshake primitives — BLAKE2s, HMAC-BLAKE2s,
 * Curve25519 (BigInteger Montgomery ladder) and ChaCha20-Poly1305 (platform).
 * Transcribed 1:1 from the authoritative wireguard-go source
 * (golang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee —
 * device/noise-helpers.go KDF1/KDF2/HMAC, device/cookie.go AddMacs,
 * tai64n/tai64n.go) and pinned byte-for-byte by unit tests against a compiled
 * Go gold reference plus an independent Python implementation.
 */

internal object Blake2s {
    private val IV = intArrayOf(
        0x6A09E667, 0xBB67AE85.toInt(), 0x3C6EF372, 0xA54FF53A.toInt(),
        0x510E527F, 0x9B05688C.toInt(), 0x1F83D9AB, 0x5BE0CD19,
    )
    private val SIGMA = arrayOf(
        intArrayOf(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
        intArrayOf(14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
        intArrayOf(11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4),
        intArrayOf(7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8),
        intArrayOf(9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13),
        intArrayOf(2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9),
        intArrayOf(12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11),
        intArrayOf(13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10),
        intArrayOf(6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5),
        intArrayOf(10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0),
    )

    /** BLAKE2s with an arbitrary digest length (≤32) and optional key. */
    fun digest(message: ByteArray, outLen: Int = 32, key: ByteArray? = null): ByteArray {
        val h = IV.copyOf()
        val keyLen = key?.size ?: 0
        h[0] = h[0] xor (0x01010000 or (keyLen shl 8) or outLen)
        // keyed hashing always prepends a full 64-byte key block (RFC 7693)
        val stream = if (key != null) key.copyOf(64) + message else message
        val n = stream.size
        val numBlocks = if (n == 0) 1 else (n + 63) / 64
        val v = IntArray(16)
        val m = IntArray(16)
        var t = 0L
        for (b in 0 until numBlocks) {
            val start = b * 64
            val copied = if (start < n) minOf(64, n - start) else 0
            val block = ByteArray(64)
            if (copied > 0) System.arraycopy(stream, start, block, 0, copied)
            val isLast = b == numBlocks - 1
            t += if (isLast) copied.toLong() else 64L
            for (i in 0 until 16) m[i] = le32(block, i * 4)
            System.arraycopy(h, 0, v, 0, 8)
            System.arraycopy(IV, 0, v, 8, 8)
            v[12] = v[12] xor t.toInt()
            v[13] = v[13] xor (t ushr 32).toInt()
            if (isLast) v[14] = v[14] xor -1
            for (r in 0 until 10) {
                val s = SIGMA[r]
                g(v, 0, 4, 8, 12, m[s[0]], m[s[1]])
                g(v, 1, 5, 9, 13, m[s[2]], m[s[3]])
                g(v, 2, 6, 10, 14, m[s[4]], m[s[5]])
                g(v, 3, 7, 11, 15, m[s[6]], m[s[7]])
                g(v, 0, 5, 10, 15, m[s[8]], m[s[9]])
                g(v, 1, 6, 11, 12, m[s[10]], m[s[11]])
                g(v, 2, 7, 8, 13, m[s[12]], m[s[13]])
                g(v, 3, 4, 9, 14, m[s[14]], m[s[15]])
            }
            for (i in 0 until 8) h[i] = h[i] xor v[i] xor v[i + 8]
        }
        val out = ByteArray(outLen)
        for (i in 0 until outLen) out[i] = ((h[i / 4] ushr (8 * (i % 4))) and 0xFF).toByte()
        return out
    }

    /** HMAC-BLAKE2s-256 (WireGuard KDF primitive — wireguard-go HMAC1/HMAC2). */
    fun hmac(key: ByteArray, vararg parts: ByteArray): ByteArray {
        val k = if (key.size > 64) digest(key, 32, null) else key
        val ipad = ByteArray(64) { i -> ((k.getOrElse(i) { 0 }).toInt() xor 0x36).toByte() }
        val opad = ByteArray(64) { i -> ((k.getOrElse(i) { 0 }).toInt() xor 0x5C).toByte() }
        val inner = digest(ipad + parts.reduce { acc, b -> acc + b }, 32, null)
        return digest(opad + inner, 32, null)
    }

    private fun g(v: IntArray, a: Int, b: Int, c: Int, d: Int, x: Int, y: Int) {
        v[a] = v[a] + v[b] + x
        v[d] = rotr(v[d] xor v[a], 16)
        v[c] = v[c] + v[d]
        v[b] = rotr(v[b] xor v[c], 12)
        v[a] = v[a] + v[b] + y
        v[d] = rotr(v[d] xor v[a], 8)
        v[c] = v[c] + v[d]
        v[b] = rotr(v[b] xor v[c], 7)
    }

    private fun rotr(x: Int, n: Int) = (x ushr n) or (x shl (32 - n))

    private fun le32(block: ByteArray, off: Int): Int =
        (block[off].toInt() and 0xFF) or
            ((block[off + 1].toInt() and 0xFF) shl 8) or
            ((block[off + 2].toInt() and 0xFF) shl 16) or
            ((block[off + 3].toInt() and 0xFF) shl 24)
}

internal object Curve25519 {
    private val P = BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19))
    private val A24 = BigInteger.valueOf(121665)

    fun publicKey(privateKey: ByteArray): ByteArray = scalarMultBase(privateKey)

    fun sharedSecret(privateKey: ByteArray, peerPublic: ByteArray): ByteArray =
        scalarMult(privateKey, peerPublic)

    fun scalarMultBase(scalar: ByteArray): ByteArray = scalarMult(scalar, uEncode(BigInteger.valueOf(9)))

    fun scalarMult(scalar: ByteArray, u: ByteArray): ByteArray {
        val k = clampScalar(scalar)
        val x1 = decodeU(u)
        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = x1
        var z3 = BigInteger.ONE
        var swap = false
        for (t in 254 downTo 0) {
            val kt = k.testBit(t)
            if (swap != kt) {
                var tmp = x2; x2 = x3; x3 = tmp
                tmp = z2; z2 = z3; z3 = tmp
            }
            swap = kt
            val a = x2.add(z2).mod(P)
            val aa = a.multiply(a).mod(P)
            val b = x2.subtract(z2).mod(P)
            val bb = b.multiply(b).mod(P)
            val e = aa.subtract(bb).mod(P)
            val c = x3.add(z3).mod(P)
            val d = x3.subtract(z3).mod(P)
            val da = d.multiply(a).mod(P)
            val cb = c.multiply(b).mod(P)
            val dacb = da.subtract(cb)
            x3 = da.add(cb).pow(2).mod(P)
            z3 = x1.multiply(dacb.pow(2)).mod(P)
            x2 = aa.multiply(bb).mod(P)
            z2 = e.multiply(aa.add(A24.multiply(e))).mod(P)
        }
        if (swap) {
            var tmp = x2; x2 = x3; x3 = tmp
            tmp = z2; z2 = z3; z3 = tmp
        }
        val zInv = z2.modPow(P.subtract(BigInteger.TWO), P)
        return uEncode(x2.multiply(zInv).mod(P))
    }

    private fun clampScalar(k: ByteArray): BigInteger {
        val s = k.copyOf()
        s[0] = (s[0].toInt() and 248).toByte()
        s[31] = ((s[31].toInt() and 127) or 64).toByte()
        return BigInteger(1, s.reversedArray())
    }

    private fun decodeU(u: ByteArray): BigInteger {
        val t = u.copyOf()
        t[31] = (t[31].toInt() and 127).toByte()
        return BigInteger(1, t.reversedArray()).mod(P)
    }

    private fun uEncode(v: BigInteger): ByteArray {
        val be = v.toByteArray() // big-endian, possible leading zero byte
        val out = ByteArray(32)
        var i = be.size - 1
        var j = 0
        while (i >= 0 && j < 32) {
            out[j] = be[i]
            i--
            j++
        }
        out[31] = (out[31].toInt() and 127).toByte()
        return out
    }
}

/**
 * v87: ChaCha20 stream cipher + Poly1305 MAC + the RFC 8439 AEAD — pure
 * Kotlin so the handshake probe works on every Android API level AND in JVM
 * unit tests (some JVM builds ship no ChaCha20 provider). Verified against
 * the RFC 8439 §2.5.2 vector.
 */
internal object ChaCha20 {
    fun xorStream(key: ByteArray, nonce: ByteArray, initialCounter: Int, data: ByteArray): ByteArray {
        val out = ByteArray(data.size)
        val state = IntArray(16)
        state[0] = 0x61707865
        state[1] = 0x3320646E
        state[2] = 0x79622D32
        state[3] = 0x6B206574
        for (i in 0 until 8) state[4 + i] = le32(key, i * 4)
        for (i in 0 until 3) state[13 + i] = le32(nonce, i * 4)
        var pos = 0
        var counter = initialCounter
        while (pos < data.size) {
            state[12] = counter++
            val block = chachaBlock(state)
            val chunk = minOf(64, data.size - pos)
            for (i in 0 until chunk) {
                out[pos + i] = (data[pos + i].toInt() xor block[i].toInt()).toByte()
            }
            pos += chunk
        }
        return out
    }

    fun block0(key: ByteArray, nonce: ByteArray): ByteArray {
        val state = IntArray(16)
        state[0] = 0x61707865
        state[1] = 0x3320646E
        state[2] = 0x79622D32
        state[3] = 0x6B206574
        for (i in 0 until 8) state[4 + i] = le32(key, i * 4)
        state[12] = 0
        for (i in 0 until 3) state[13 + i] = le32(nonce, i * 4)
        return chachaBlock(state)
    }

    private fun chachaBlock(state: IntArray): ByteArray {
        val x = state.copyOf()
        repeat(10) {
            quarter(x, 0, 4, 8, 12); quarter(x, 1, 5, 9, 13)
            quarter(x, 2, 6, 10, 14); quarter(x, 3, 7, 11, 15)
            quarter(x, 0, 5, 10, 15); quarter(x, 1, 6, 11, 12)
            quarter(x, 2, 7, 8, 13); quarter(x, 3, 4, 9, 14)
        }
        val out = ByteArray(64)
        for (i in 0 until 16) putLe32(out, i * 4, x[i] + state[i])
        return out
    }

    private fun quarter(x: IntArray, a: Int, b: Int, c: Int, d: Int) {
        x[a] += x[b]
        x[d] = rotl(x[d] xor x[a], 16)
        x[c] += x[d]
        x[b] = rotl(x[b] xor x[c], 12)
        x[a] += x[b]
        x[d] = rotl(x[d] xor x[a], 8)
        x[c] += x[d]
        x[b] = rotl(x[b] xor x[c], 7)
    }

    /** ChaCha rotates LEFT (BLAKE2 rotates right — the v87 first draft mixed them up). */
    private fun rotl(x: Int, n: Int) = (x shl n) or (x ushr (32 - n))

    private fun le32(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xFF) or
            ((b[off + 1].toInt() and 0xFF) shl 8) or
            ((b[off + 2].toInt() and 0xFF) shl 16) or
            ((b[off + 3].toInt() and 0xFF) shl 24)

    private fun putLe32(b: ByteArray, off: Int, v: Int) {
        b[off] = v.toByte()
        b[off + 1] = (v ushr 8).toByte()
        b[off + 2] = (v ushr 16).toByte()
        b[off + 3] = (v ushr 24).toByte()
    }
}

internal object Poly1305 {
    fun mac(key: ByteArray, msg: ByteArray): ByteArray {
        val p = BigInteger.TWO.pow(130).subtract(BigInteger.valueOf(5))
        val rBytes = key.copyOf(16)
        for (i in intArrayOf(3, 7, 11, 15)) rBytes[i] = (rBytes[i].toInt() and 0x0F).toByte()
        for (i in intArrayOf(4, 8, 12)) rBytes[i] = (rBytes[i].toInt() and 0xFC).toByte()
        val r = BigInteger(1, rBytes.reversedArray())
        val s = BigInteger(1, key.copyOfRange(16, 32).reversedArray())
        var acc = BigInteger.ZERO
        var off = 0
        while (off < msg.size) {
            val chunk = minOf(16, msg.size - off)
            val block = ByteArray(chunk)
            System.arraycopy(msg, off, block, 0, chunk)
            val n = BigInteger(1, block.reversedArray()).add(BigInteger.ONE.shiftLeft(8 * chunk))
            acc = acc.add(n).multiply(r).mod(p)
            off += chunk
        }
        acc = acc.add(s)
        val tag = acc.and(BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE))
        val out = ByteArray(16)
        val be = tag.toByteArray()
        var i = be.size - 1
        var j = 0
        while (i >= 0 && j < 16) {
            out[j] = be[i]
            i--
            j++
        }
        return out
    }
}

internal object WgAead {
    /** ChaCha20-Poly1305 (RFC 8439), 12-byte nonce, WireGuard ZeroNonce = 12 zero bytes. */
    fun seal(key: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray {
        val nonce = ByteArray(12)
        val polyKey = ChaCha20.block0(key, nonce).copyOf(32)
        val ct = ChaCha20.xorStream(key, nonce, 1, plaintext)
        val macData = java.io.ByteArrayOutputStream().apply {
            write(aad)
            pad16(aad.size)
            write(ct)
            pad16(ct.size)
            fun le64(v: Long) {
                for (i in 0 until 8) write(((v ushr (8 * i)) and 0xFF).toInt())
            }
            le64(aad.size.toLong())
            le64(ct.size.toLong())
        }.toByteArray()
        return ct + Poly1305.mac(polyKey, macData)
    }

    private fun java.io.ByteArrayOutputStream.pad16(n: Int) {
        val rem = n % 16
        if (rem != 0) write(ByteArray(16 - rem))
    }
}

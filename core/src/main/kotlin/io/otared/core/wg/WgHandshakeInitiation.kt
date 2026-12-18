package io.otared.core.wg

import java.io.ByteArrayOutputStream

/**
 * v87: WireGuard handshake initiation builder (Noise_IKpsk2). Transcribed 1:1
 * from wireguard-go device/noise-protocol.go CreateMessageInitiation + marshal
 * + cookie.go AddMacs + tai64n.go — and pinned byte-for-byte by
 * WgHandshakeTest against a compiled Go gold reference (see
 * WgHandshakeTest.GOLD). Used by the app's pre-flight probe to prove, BEFORE
 * the tunnel starts, whether the server answers this peer's REAL handshake.
 *
 * Note: the pre-shared key does NOT take part in the initiation (wireguard-go
 * mixes the PSK only into the response/symmetric-session derivation), so this
 * builder is correct for both psk and psk-less profiles.
 */
object WgHandshakeInitiation {
    const val MESSAGE_SIZE = 148
    const val RESPONSE_SIZE = 92

    fun build(
        initiatorPrivate: ByteArray,
        responderPublic: ByteArray,
        ephemeralPrivate: ByteArray,
        senderIndex: Int,
        timestampSeconds: Long,
        timestampNanos: Int,
    ): ByteArray {
        require(initiatorPrivate.size == 32) { "initiator private key must be 32 bytes" }
        require(responderPublic.size == 32) { "responder public key must be 32 bytes" }
        require(ephemeralPrivate.size == 32) { "ephemeral private key must be 32 bytes" }

        val initiatorPublic = Curve25519.publicKey(initiatorPrivate)
        val ePublic = Curve25519.publicKey(ephemeralPrivate)

        var ck = Blake2s.digest("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".toByteArray(Charsets.US_ASCII))
        var h = Blake2s.digest(ck + "WireGuard v1 zx2c4 Jason@zx2c4.com".toByteArray(Charsets.US_ASCII))
        h = Blake2s.digest(h + responderPublic)

        // mixKey(e_pub) → KDF1: chainKey = HMAC(HMAC(chainKey, e_pub), 0x1)
        ck = Blake2s.hmac(Blake2s.hmac(ck, ePublic), byteArrayOf(0x01))
        h = Blake2s.digest(h + ePublic)

        // ss = DH(e_priv, responder); chainKey, key = KDF2(chainKey, ss)
        val (ck2, k1) = kdf2(ck, Curve25519.sharedSecret(ephemeralPrivate, responderPublic))
        ck = ck2
        val staticCt = WgAead.seal(k1, initiatorPublic, h)
        h = Blake2s.digest(h + staticCt)

        // ss2 = DH(initiator_priv, responder); chainKey, key = KDF2(chainKey, ss2)
        val (_, k2) = kdf2(ck, Curve25519.sharedSecret(initiatorPrivate, responderPublic))

        // TAI64N: BE64(0x400000000000000a + secs) || BE32(nanos &^ 0xffffff)
        val ts = ByteArray(12)
        putBe64(ts, 0, 0x400000000000000aL + timestampSeconds)
        putBe32(ts, 8, timestampNanos and -0x1000000)
        val tsCt = WgAead.seal(k2, ts, h)

        // marshal: type LE32(1) | sender LE32 | e_pub | static_ct | ts_ct | mac1 | mac2(zero)
        val msg = ByteArray(MESSAGE_SIZE)
        putLe32(msg, 0, 1)
        putLe32(msg, 4, senderIndex)
        ePublic.copyInto(msg, 8)
        staticCt.copyInto(msg, 40)
        tsCt.copyInto(msg, 88)
        // mac1 = blake2s-128(key = blake2s("mac1----" || responder_public), msg[:116])
        val mac1Key = Blake2s.digest("mac1----".toByteArray(Charsets.US_ASCII) + responderPublic)
        Blake2s.digest(msg.copyOf(116), outLen = 16, key = mac1Key).copyInto(msg, 116)
        return msg
    }

    /** A valid handshake response: type 2 (LE32) and receiver index == our sender. */
    fun isResponse(packet: ByteArray, senderIndex: Int): Boolean =
        packet.size >= RESPONSE_SIZE &&
            packet[0].toInt() == 2 &&
            le32(packet, 8) == senderIndex

    private fun kdf2(key: ByteArray, input: ByteArray): Pair<ByteArray, ByteArray> {
        val prk = Blake2s.hmac(key, input)
        val t0 = Blake2s.hmac(prk, byteArrayOf(0x01))
        val t1 = Blake2s.hmac(prk, t0, byteArrayOf(0x02))
        return t0 to t1
    }

    private fun putLe32(b: ByteArray, off: Int, v: Int) {
        b[off] = v.toByte()
        b[off + 1] = (v ushr 8).toByte()
        b[off + 2] = (v ushr 16).toByte()
        b[off + 3] = (v ushr 24).toByte()
    }

    private fun putBe32(b: ByteArray, off: Int, v: Int) {
        b[off] = (v ushr 24).toByte()
        b[off + 1] = (v ushr 16).toByte()
        b[off + 2] = (v ushr 8).toByte()
        b[off + 3] = v.toByte()
    }

    private fun putBe64(b: ByteArray, off: Int, v: Long) {
        for (i in 0 until 8) b[off + i] = (v ushr (8 * (7 - i))).toByte()
    }

    private fun le32(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xFF) or
            ((b[off + 1].toInt() and 0xFF) shl 8) or
            ((b[off + 2].toInt() and 0xFF) shl 16) or
            ((b[off + 3].toInt() and 0xFF) shl 24)
}

/** Hex helper shared by the probe and the tests. */
fun ByteArray.toHex(): String {
    val sb = ByteArrayOutputStream(size * 2)
    for (b in this) sb.write("%02x".format(b).toByteArray())
    return String(sb.toByteArray(), Charsets.US_ASCII)
}

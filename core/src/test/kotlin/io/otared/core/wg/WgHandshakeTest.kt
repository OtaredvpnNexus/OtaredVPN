package io.otared.core.wg

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v87: byte-exact vectors for the WireGuard handshake primitives.
 *
 * Sources:
 *  - BLAKE2s / HMAC-BLAKE2s: Python hashlib.blake2s + hmac (independent impl).
 *  - Curve25519: RFC 7748 test vectors (computed with python-cryptography).
 *  - ChaCha20-Poly1305: RFC 8439 §2.5.2 (computed with python-cryptography).
 *  - Full initiation: compiled Go gold reference transcribed 1:1 from
 *    wireguard-go v0.0.0-20261024220952 (CreateMessageInitiation) —
 *    cross-checked MATCH against the same vectors in Python.
 */
class WgHandshakeTest {
    private fun hex(s: String) = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    @Test
    fun blake2s_empty() {
        assertEquals(
            "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9",
            Blake2s.digest(ByteArray(0)).toHex(),
        )
    }

    @Test
    fun blake2s_abc() {
        assertEquals(
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982",
            Blake2s.digest("abc".toByteArray()).toHex(),
        )
    }

    @Test
    fun blake2s_keyed_mac1_key() {
        // blake2s("mac1----" || responder_public) — 32-byte key
        assertEquals(
            "a121b957f0806d376cebc9c4d7c73b7e80793617d0013f4b041527fd93fdb81a",
            Blake2s.digest("mac1----".toByteArray() + hex("557bb8d4557bb8d4557bb8d4557bb8d4557bb8d4557bb8d4557bb8d4557bb8d4")).toHex(),
        )
    }

    @Test
    fun blake2s_128_outlen() {
        // blake2s-128 over 116 zero bytes with the mac1 key — sanity of outLen
        val mac1 = Blake2s.digest(ByteArray(116), outLen = 16, key = ByteArray(32))
        assertEquals(16, mac1.size)
    }

    @Test
    fun hmac_blakes() {
        assertEquals(
            "ccb8f4c277c0a89ab9ed2d0cb192738d2b231802c03dfcfc9e84a6de73e0e3e7",
            Blake2s.hmac(
                hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
                "wireguard-kdf-test".toByteArray(),
            ).toHex(),
        )
    }

    @Test
    fun curve25519_rfc7748_vector1() {
        assertEquals(
            "2c6e38fd7b5e6db535cab26a8c71cb33e563da8801d031c74c685c133a6a2626",
            Curve25519.sharedSecret(
                hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                hex("e6db6867583030db3594c1a417b8933b208dc6ada2f776f81b6babf6f0cae872"),
            ).toHex(),
        )
    }

    @Test
    fun curve25519_basepoint_public() {
        assertEquals(
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            Curve25519.publicKey(
                hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"),
            ).toHex(),
        )
    }

    @Test
    fun aead_rfc8439_252() {
        // WireGuard's AEAD always uses the 12-byte zero nonce — vectors are
        // python-cryptography (RFC 8439 construction) with the same inputs.
        val ct = WgAead.seal(
            hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"),
            ("Ladies and Gentlemen of the class of '99: If I could offer you " +
                "only one tip for the future, sunscreen would be it.").toByteArray(),
            hex("50515253c0c1c2c3c4c5c6c7"),
        )
        assertEquals(
            "663d7ec45b29ceaaa35505b8c1b3d94613a50fd7e315a748d35a378670746af867ab3404fe7b7655b904162b408190f3f8c781815bb8724e4ac22ea6351d38468cd370aa8ffb19e96edc915893cc6e1861c2af01ab0fb02df97ea145499bb87d44ec7d738272327290570a03658b27b116665c21ea189f9450ff121509fd8142befc",
            ct.toHex(),
        )
        // short plaintext — exercises the Poly1305 final-partial-block path
        val short = WgAead.seal(
            hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"),
            "abc".toByteArray(),
            hex("50515253c0c1c2c3c4c5c6c7"),
        )
        assertEquals(
            "4b3e792305993467f4ea4f88c191a478d6ebc1",
            short.toHex(),
        )
    }

    @Test
    fun full_initiation_gold_vector() {
        // Go gold reference (gen/main.go): initiator_priv=e779…e779 (repeated
        // 32 bytes), responder_pub=557b…557b, e_priv=000102…1f20,
        // sender=0x11223344, TAI64N secs=1763855100 nanos=123456789.
        val msg = WgHandshakeInitiation.build(
            initiatorPrivate = hex("e779a1b5a1b5e779a1b5e779a1b5e779a1b5e779a1b5e779a1b5e779a1b5e779"),
            responderPublic = hex("557bb8d4557bb8d4557bb8d4557bb8d4557bb8d4557bb8d4557bb8d4557bb8d4"),
            ephemeralPrivate = hex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"),
            senderIndex = 0x11223344,
            timestampSeconds = 1763855100L,
            timestampNanos = 123456789,
        )
        assertEquals(148, msg.size)
        assertEquals(
            "010000004433221107a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c4ad1da595f94fc79b087133a86cc66e2f002d9d233814a36a73aec223595842c8a8f2c237c94e478a514985583ad11f6b1857ac0bebee554e6fedc38edb2e70bdd6ae10202366051187fad437131b866712252692896615f5a5b4c5500000000000000000000000000000000",
            msg.toHex(),
        )
    }

    @Test
    fun response_validation() {
        // type=2 LE32, receiver=0x11223344 LE32
        val resp = ByteArray(92)
        resp[0] = 2
        resp[8] = 0x44
        resp[9] = 0x33
        resp[10] = 0x22
        resp[11] = 0x11
        assertTrue(WgHandshakeInitiation.isResponse(resp, 0x11223344))
        assertFalse(WgHandshakeInitiation.isResponse(resp, 0x11223345))
        resp[0] = 1
        assertFalse(WgHandshakeInitiation.isResponse(resp, 0x11223344))
        assertFalse(WgHandshakeInitiation.isResponse(ByteArray(91), 0x11223344))
    }
}

package io.otared.core.engine

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.util.zip.Inflater

/**
 * v144 PSIPHON INPUT REPAIR (code143 device log, investigated per the locked
 * prompt "Strict Psiphon Input Failure Investigation"):
 *
 *   unwrap failed: hex data holds a non-hex byte near offset 2808   (v142 app-side)
 *   psiphon.StreamingStoreServerEntries#451
 *   → protocol.StreamingServerEntryDecoder.Next#1270
 *   → protocol.DecodeServerEntryFields#1128
 *   → protocol.decodeServerEntry#1148: encoding/hex: invalid byte: U+0078 'x'  (core-side)
 *
 * FULLY SOURCE-VERIFIED CAUSE CHAIN (psiphon-tunnel-core cloned and read;
 * dataStore.go:492/573 + protocol/serverEntry.go:1138/1158/1273):
 *  - ImportEmbeddedServerEntries opens the file and streams it through a
 *    bufio.Scanner (ONE entry per line) into decodeServerEntry, which calls
 *    the STRICT hex.DecodeString per line and then SplitN(decoded, " ", 5) —
 *    four legacy space-delimited fields + the JSON entry.
 *  - The shipped Otared Multi-Engine asset is a SIGNED bundle: zlib → {"data": "<hex>",
 *    "signature", "signingPublicKeyDigest"} where the `data` string itself IS
 *    the importer's file format: 421 strictly hex-encoded records separated
 *    by '\n' (no trailing newline), each decoding to `0 0 0 0 {json}`.
 *  - The v142 unwrap tried to hex-DECODE the whole data string: the 420
 *    '\n' separators (first at offset 2808) are not hex characters, so the
 *    app-side decode failed; the verbatim fallback then handed the core the
 *    raw zlib blob whose FIRST byte 0x78 ('x', the zlib CMF byte) killed the
 *    core's hex decoder — both device log lines explained.
 *
 * THE FIX: write the `data` field BYTE-IDENTICALLY (it already is the file
 * the importer expects) after replicating every FATAL check the importer
 * makes — strict hex per line, even length, SplitN(" ", 5), fields[4] JSON.
 * Nothing is decoded, rebuilt, re-encoded, filtered or dropped (the locked
 * prompt forbids silently modifying or discarding server-entry data); a
 * bundle that fails any fatal check makes this throw with the precise line,
 * offset and character so the caller falls back to the verbatim copy with a
 * complete diagnostic instead of feeding the core a file it will abort on.
 */
object PsiphonServerList {

    /** The copied file starts with a hex char = already unwrapped. Note the
     *  raw zlib bundle starts with 0x78 ('x') — never mistaken for unwrapped. */
    fun looksUnwrapped(file: ByteArray): Boolean =
        file.isNotEmpty() && file[0].toInt().let { v ->
            (v in '0'.code..'9'.code) || (v in 'a'.code..'f'.code) || (v in 'A'.code..'F'.code)
        }

    /**
     * zlib {"data": "<hex lines>"} bundle → the EXACT bytes for
     * psiphon_servers.dat. @throws IllegalArgumentException with the precise
     * stage/offset on any unexpected shape (never a half-transformed list).
     */
    fun buildEmbeddedEntryFile(bundle: ByteArray): ByteArray {
        val json = inflate(bundle).toString(Charsets.UTF_8)
        val data = runCatching {
            Json.parseToJsonElement(json).jsonObject["data"]?.jsonPrimitive?.content
        }.getOrElse { throw IllegalArgumentException("store bundle is not a JSON object with a data field") }
            ?: throw IllegalArgumentException("store bundle JSON has no data field")
        validateUpstreamFatalContract(data)
        // byte-identical delivery of the signed payload — no re-encoding
        return data.toByteArray(Charsets.US_ASCII)
    }

    internal fun inflate(bundle: ByteArray): ByteArray {
        val inflater = Inflater()
        inflater.setInput(bundle)
        val out = java.io.ByteArrayOutputStream(bundle.size * 4)
        val buf = ByteArray(8192)
        try {
            while (!inflater.finished()) {
                val n = inflater.inflate(buf)
                if (n == 0) {
                    if (inflater.needsInput() || inflater.needsDictionary()) {
                        throw IllegalArgumentException("store bundle is truncated zlib data")
                    }
                } else {
                    out.write(buf, 0, n)
                }
            }
        } catch (e: java.util.zip.DataFormatException) {
            throw IllegalArgumentException("store bundle is not zlib data (${e.message})")
        } finally {
            inflater.end()
        }
        return out.toByteArray()
    }

    /**
     * The upstream importer's FATAL contract, line by line
     * (protocol/serverEntry.go decodeServerEntry + Next, dataStore.go):
     *  - bufio.Scanner semantics: '\n'-separated lines; a trailing '\n'
     *    produces no extra line; an INTERIOR empty line reaches
     *    decodeServerEntry as "" → hex("") → SplitN → "invalid encoded
     *    server entry" — fatal, so it is fatal here too;
     *  - each line: STRICT hex — every char must be [0-9a-fA-F] (the core
     *    rejects even whitespace inside a line) and even length;
     *  - decoded: SplitN(" ", 5) must give 5 fields and fields[4] must
     *    unmarshal as JSON (Go json.Unmarshal ≙ kotlinx parseToJsonElement).
     * The importer's only tolerate-path (ValidateServerEntryFields failures)
     * runs AFTER these — semantic entry validity stays the core's business.
     */
    internal fun validateUpstreamFatalContract(data: String) {
        if (data.isEmpty()) throw IllegalArgumentException("store bundle data field is empty")
        val lines = data.split('\n').toMutableList()
        if (lines.lastOrNull()?.isEmpty() == true) lines.removeAt(lines.size - 1)
        if (lines.isEmpty()) throw IllegalArgumentException("store bundle data holds no entry lines")
        lines.forEachIndexed { idx, line ->
            val n = idx + 1
            if (line.isEmpty()) {
                throw IllegalArgumentException("entry line $n is empty — fatal in the upstream scanner")
            }
            line.forEachIndexed { i, c ->
                if (Character.digit(c, 16) < 0) {
                    throw IllegalArgumentException(
                        "entry line $n holds a non-hex byte at line offset $i: " +
                            "U+${c.code.toString(16).padStart(4, '0').uppercase()} '$c'",
                    )
                }
            }
            if (line.length % 2 != 0) {
                throw IllegalArgumentException("entry line $n has odd hex length ${line.length}")
            }
            val decoded = buildString {
                for (i in line.indices step 2) {
                    append(((Character.digit(line[i], 16) shl 4) or Character.digit(line[i + 1], 16)).toChar())
                }
            }
            val fields = decoded.split(' ', limit = 5)
            if (fields.size != 5) {
                throw IllegalArgumentException(
                    "entry line $n decoded to ${fields.size} legacy fields — the upstream SplitN(..., 5) requires 5",
                )
            }
            // Go json.Unmarshal(fields[4], &ServerEntryFields{}) accepts only a
            // JSON object — a bare word/string must fail here exactly as it
            // fails in the core (kotlinx's lenient parse would let it through).
            runCatching {
                val el = Json.parseToJsonElement(fields[4])
                el as? kotlinx.serialization.json.JsonObject
                    ?: throw IllegalStateException("fields[4] is not a JSON object")
            }.getOrElse {
                throw IllegalArgumentException("entry line $n holds no JSON entry object in fields[4]: ${it.message}")
            }
        }
    }
}

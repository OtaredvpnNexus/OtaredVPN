package io.otared.core.engine

import io.otared.core.engine.PsiphonServerList.buildEmbeddedEntryFile
import io.otared.core.engine.PsiphonServerList.looksUnwrapped
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.zip.Deflater
import kotlin.text.encodeToByteArray

/**
 * v144 PSIPHON INPUT REPAIR tests (code143 device-log investigation). The
 * code143 log proved BOTH failure layers: the v142 app-side unwrap died on
 * the data field's '\n' separators ("non-hex byte near offset 2808") and the
 * verbatim fallback fed the core the raw zlib blob whose first byte 0x78
 * ('x') killed the strict per-line hex decoder. The upstream contract
 * (psiphon-tunnel-core dataStore.go:492/573 + protocol/serverEntry.go
 * :1138/:1158/:1273, cloned and read) is: ONE strictly hex-encoded record per
 * line, SplitN(decoded, " ", 5), fields[4] JSON — and the shipped bundle's
 * `data` field IS exactly that file. These tests pin the byte-identical
 * delivery with fixtures in the REAL asset shape (hex lines with '\n') —
 * the v142 fixtures encoded a single space-joined stream and were therefore
 * mock-true but device-false.
 */
class PsiphonServerListTest {

    /** Builds the REAL shipped shape: zlib({"data": "<hexline>\n<hexline>…"}). */
    private fun bundle(vararg entryLines: String): ByteArray {
        val data = entryLines.joinToString("\n") { line -> hexOf(line) }
        val json = """{"data": "$data"}"""
        val def = Deflater()
        def.setInput(json.encodeToByteArray())
        def.finish()
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(4096)
        while (!def.finished()) out.write(buf, 0, def.deflate(buf))
        def.end()
        return out.toByteArray()
    }

    private fun hexOf(s: String): String =
        s.encodeToByteArray().joinToString("") { "%02x".format(it) }

    @Test
    fun bundleDataIsDeliveredByteIdenticallyAsTheImporterFile() {
        val first = "0 0 0 0 {\"capabilities\":[\"SSH\"],\"ipAddress\":\"1.2.3.4\"}"
        val second = "0 0 0 0 {\"capabilities\":[\"OSSH\",\"QUIC\"],\"ipAddress\":\"5.6.7.8\"}"
        val dataField = "${hexOf(first)}\n${hexOf(second)}" // no trailing newline — like the real asset
        val file = buildEmbeddedEntryFile(bundle(first, second))
        assertEquals(dataField, String(file, Charsets.US_ASCII))
        assertTrue(looksUnwrapped(file))
        // the core's own first fatal step: strict hex per line, then the
        // decoded line carries the 4 legacy fields + JSON (SplitN(..., 5))
        assertEquals(5, first.split(" ", limit = 5).size)
        assertTrue(first.endsWith("}"))
    }

    @Test
    fun trailingNewlineInDataIsPreservedNotAdded() {
        val first = "0 0 0 0 {\"ipAddress\":\"1.2.3.4\"}"
        val withTrailing = "${hexOf(first)}\n"
        val json = """{"data": "$withTrailing"}"""
        val def = Deflater()
        def.setInput(json.encodeToByteArray()); def.finish()
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(4096)
        while (!def.finished()) out.write(buf, 0, def.deflate(buf))
        def.end()
        assertEquals(withTrailing, String(buildEmbeddedEntryFile(out.toByteArray()), Charsets.US_ASCII))
    }

    @Test
    fun psiphonServerListAssetIsNotBundledInV220ProductionRelease() {
        // v2.2.0 Production Policy (Section 2): Psiphon is Coming Soon and its
        // binary + server list asset are intentionally excluded from the release package.
        val candidates = listOf(
            File("../app/src/main/assets/psiphon_servers.dat"),
            File("../../app/src/main/assets/psiphon_servers.dat"),
            File("app/src/main/assets/psiphon_servers.dat"),
        )
        assertTrue(
            "psiphon_servers.dat must not be bundled in v2.2.0 production assets",
            candidates.none { it.exists() },
        )
    }

    @Test
    fun theCode143DeviceFailureShapesFailLoudlyWithPreciseDiagnostics() {
        // a non-hex byte INSIDE a line: the core's device error was 'x' at
        // file offset 0 via the verbatim fallback; here the same U+0078 'x'
        // planted inside a hex line must fail LOUDLY with the exact char
        val lineWithX = hexOf("0 0 0 0 {\"ipAddress\":\"1.2.3.4\"}").let { it.substring(0, 4) + "x" + it.substring(5) }
        val e1 = assertThrows(IllegalArgumentException::class.java) {
            buildEmbeddedEntryFile(zlibOf("""{"data": "$lineWithX"}"""))
        }
        assertTrue(e1.message!!.contains("non-hex byte") && e1.message!!.contains("'x'"))
        // odd hex length inside a line
        val odd = hexOf("0 0 0 0 {\"ipAddress\":\"1.2.3.4\"}").dropLast(1)
        val e2 = assertThrows(IllegalArgumentException::class.java) {
            val json = """{"data": "$odd"}"""
            buildEmbeddedEntryFile(zlibOf(json))
        }
        assertTrue(e2.message!!.contains("odd hex length"))
        // a decoded line with only 4 legacy fields (no JSON) — fatal upstream
        val e3 = assertThrows(IllegalArgumentException::class.java) {
            buildEmbeddedEntryFile(bundle("0 0 0 0"))
        }
        assertTrue(e3.message!!.contains("legacy fields"))
        // fields[4] not JSON — fatal upstream
        val e4 = assertThrows(IllegalArgumentException::class.java) {
            buildEmbeddedEntryFile(bundle("0 0 0 0 not-json"))
        }
        assertTrue(e4.message!!.contains("JSON"))
        // interior empty line — fatal in the upstream scanner
        val e5 = assertThrows(IllegalArgumentException::class.java) {
            val json = """{"data": "${hexOf("0 0 0 0 {\"ipAddress\":\"1.2.3.4\"}")}\n\n${hexOf("0 0 0 0 {\"ipAddress\":\"5.6.7.8\"}")}"}"""
            buildEmbeddedEntryFile(zlibOf(json))
        }
        assertTrue(e5.message!!.contains("empty"))
        // truncated zlib + missing data field
        assertThrows(IllegalArgumentException::class.java) {
            buildEmbeddedEntryFile(byteArrayOf(0x78.toByte(), 0x9c.toByte()) + "not-zlib".encodeToByteArray())
        }
        assertThrows(IllegalArgumentException::class.java) {
            buildEmbeddedEntryFile(zlibOf("{\"signature\": \"abc\"}"))
        }
    }

    @Test
    fun theRawZlibAssetIsDetectedAsNotYetUnwrapped() {
        // 0x78 = 'x' — exactly the byte the code143 device log died on
        assertTrue(!looksUnwrapped(byteArrayOf(0x78.toByte(), 0x9c.toByte())))
        assertTrue(looksUnwrapped("302030203020\n".encodeToByteArray()))
    }

    private fun zlibOf(json: String): ByteArray {
        val def = Deflater()
        def.setInput(json.encodeToByteArray()); def.finish()
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(4096)
        while (!def.finished()) out.write(buf, 0, def.deflate(buf))
        def.end()
        return out.toByteArray()
    }
}

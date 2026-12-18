package io.otared.vpn.license

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Phase 1 License Security contract tests.
 *
 * Security rule: NO production license key is ever stored in test source code.
 * All exact-match invariants are verified against a synthetic test-only key
 * and its domain-separated SHA-256 digest via [LicenseGate.matchesAgainstDigest],
 * while the live build digest is verified for structural validity and rejection
 * of empty / malformed / legacy-style inputs.
 */
class LicenseGateKeyContractTest {

    /** Synthetic test-only license string — NOT a production key. */
    private val syntheticLicense = "OTA://TESTKEY1234567890ABCDEFGHJKMNPQR"
    private val syntheticDigest = LicenseGate.sha256(LicenseGate.HASH_DOMAIN + syntheticLicense)

    @Test
    fun `build carries a valid 64-char SHA-256 digest`() {
        assertTrue(LicenseGate.isConfiguredDigestValid())
    }

    @Test
    fun `exact license matches its domain-separated digest`() {
        assertTrue(LicenseGate.matchesAgainstDigest(syntheticLicense, syntheticDigest))
    }

    @Test
    fun `paste artifacts — surrounding whitespace only — still validate`() {
        assertTrue(LicenseGate.matchesAgainstDigest("  $syntheticLicense  ", syntheticDigest))
        assertTrue(LicenseGate.matchesAgainstDigest("\n$syntheticLicense\t\n", syntheticDigest))
    }

    @Test
    fun `empty blank and whitespace never validate`() {
        assertFalse(LicenseGate.matches(""))
        assertFalse(LicenseGate.matches("   "))
        assertFalse(LicenseGate.matches("\n\t"))
        assertFalse(LicenseGate.matchesAgainstDigest("", syntheticDigest))
        assertFalse(LicenseGate.matchesAgainstDigest("   ", syntheticDigest))
    }

    @Test
    fun `incomplete truncated and extended variants are rejected`() {
        assertFalse(LicenseGate.matchesAgainstDigest(syntheticLicense.dropLast(1), syntheticDigest))
        assertFalse(LicenseGate.matchesAgainstDigest(syntheticLicense.drop(1), syntheticDigest))
        assertFalse(LicenseGate.matchesAgainstDigest(syntheticLicense + "X", syntheticDigest))
    }

    @Test
    fun `one-character changes are rejected`() {
        assertFalse(LicenseGate.matchesAgainstDigest(syntheticLicense.replace("TESTKEY", "TESTKEZ"), syntheticDigest))
        assertFalse(LicenseGate.matchesAgainstDigest(syntheticLicense.replace("NPQR", "NPQS"), syntheticDigest))
        assertFalse(LicenseGate.matchesAgainstDigest(syntheticLicense.replace("OTA://", "OTA::/"), syntheticDigest))
    }

    @Test
    fun `case changes are rejected — the license text is exact`() {
        assertFalse(LicenseGate.matchesAgainstDigest(syntheticLicense.lowercase(), syntheticDigest))
        assertFalse(LicenseGate.matchesAgainstDigest(syntheticLicense.replace("OTA", "ota"), syntheticDigest))
        assertFalse(LicenseGate.matchesAgainstDigest(syntheticLicense.replace("ABCDEF", "abcdef"), syntheticDigest))
    }

    @Test
    fun `malformed or empty expected digest never validates any key`() {
        assertFalse(LicenseGate.matchesAgainstDigest(syntheticLicense, ""))
        assertFalse(LicenseGate.matchesAgainstDigest(syntheticLicense, "not-a-sha256"))
        assertFalse(LicenseGate.matchesAgainstDigest(syntheticLicense, syntheticDigest.dropLast(1)))
    }

    @Test
    fun `legacy hex style and device-bound keys are rejected by live gate`() {
        assertFalse(LicenseGate.matches("0".repeat(84)))
        assertFalse(LicenseGate.matches("OTAR-1A2B-3C4D-5E6F"))
        assertFalse(LicenseGate.matches("license"))
        assertFalse(LicenseGate.matches(syntheticLicense))
    }

    @Test
    fun `matcher is pure and never mutates global unlock state`() {
        val before = runCatching { LicenseGate.isUnlocked() }.getOrDefault(false)
        assertTrue(LicenseGate.matchesAgainstDigest(syntheticLicense, syntheticDigest))
        assertEquals(before, runCatching { LicenseGate.isUnlocked() }.getOrDefault(false))
    }
}

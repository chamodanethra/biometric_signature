package com.visionflutter.biometric_signature

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class SecurityHardeningTest {
    @get:Rule val scratch = TemporaryFolder()

    @Test
    fun `validateNewKeyAlias accepts default and safe aliases`() {
        assertNull(Constants.validateNewKeyAlias(null))
        assertNull(Constants.validateNewKeyAlias("payment_key"))
        assertNull(Constants.validateNewKeyAlias("user-123"))
        assertNull(Constants.validateNewKeyAlias("a".repeat(Constants.MAX_KEY_ALIAS_UTF8_BYTES)))
    }

    @Test
    fun `validateNewKeyAlias rejects unsafe aliases matching cross-platform contract`() {
        val invalidAliases = listOf(
            "",
            "   ",
            "\t\n",
            "a".repeat(Constants.MAX_KEY_ALIAS_UTF8_BYTES + 1),
            "é".repeat(65), // 130 UTF-8 bytes
            "a\u0000b",
            "a\nb",
            "a\rb",
            "a\u001Fb",
            "a\u007Fb",
            "a\u0085b",
            "a\u009Fb",
            "a\u061Cb",
            "a\u200Eb",
            "a\u200Fb",
            "a\u202Eb",
            "a\u2066b",
            "a\u2069b",
            "a/b",
            "a\\b",
            ".",
            "..",
            "a.b",
            "../secret"
        )
        for (alias in invalidAliases) {
            assertNotNull("Expected alias to be rejected: ${alias.toByteArray().contentToString()}", Constants.validateNewKeyAlias(alias))
        }
    }

    @Test
    fun `safeKeyFilename blocks backslashes and control characters`() {
        assertTrue(safeKeyFilename("biometric_ec_wrapped_valid.bin"))
        assertFalse(safeKeyFilename("biometric_ec_wrapped_a\\b.bin"))
        assertFalse(safeKeyFilename("biometric_ec_wrapped_a\nb.bin"))
        assertFalse(safeKeyFilename("biometric_ec_wrapped_a\rb.bin"))
        assertFalse(safeKeyFilename("biometric_ec_wrapped_a\u007Fb.bin"))
        assertFalse(safeKeyFilename("biometric_ec_wrapped_a\u0085b.bin"))
    }

    @Test
    fun `wipeAndDeleteIfPresent clears multi-chunk files and deletes them`() {
        val file = scratch.newFile("secret.bin")
        file.writeBytes(ByteArray(10000) { 0x5A })
        assertTrue(file.exists())
        file.wipeAndDeleteIfPresent()
        assertFalse(file.exists())
        // Idempotent when missing.
        file.wipeAndDeleteIfPresent()
        assertFalse(file.exists())
    }

    @Test
    fun `isHardwareBackedSecurityLevel accepts only non-software known levels`() {
        assertTrue(isHardwareBackedSecurityLevel(KeySecurityLevel.STRONG_BOX))
        assertTrue(isHardwareBackedSecurityLevel(KeySecurityLevel.TRUSTED_ENVIRONMENT))
        assertTrue(isHardwareBackedSecurityLevel(KeySecurityLevel.SECURE_HARDWARE))
        assertFalse(isHardwareBackedSecurityLevel(KeySecurityLevel.SOFTWARE))
        assertFalse(isHardwareBackedSecurityLevel(null))
    }

    @Test
    fun `KeyPolicyUnsupportedException maps to NOT_SUPPORTED with its message`() {
        val error = KeyPolicyUnsupportedException("Hardware-backed key storage is not available on this device")
        assertEquals(BiometricError.NOT_SUPPORTED, ErrorMapper.mapToBiometricError(error))
        assertEquals(
            "Hardware-backed key storage is not available on this device",
            ErrorMapper.safeErrorMessage(error)
        )
    }
}

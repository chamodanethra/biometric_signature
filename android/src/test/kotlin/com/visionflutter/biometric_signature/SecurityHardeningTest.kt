package com.visionflutter.biometric_signature

import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class SecurityHardeningTest {
    @get:Rule val scratch = TemporaryFolder()

    @Test
    fun `stored key guard rejects missing or incompatible properties before use`() {
        val requirements = KeyUseRequirements(
            authentication = true, hardware = true, unlocked = true,
            enrollment = true, biometricOnly = true
        )
        val valid = KeyDescription(KeySecurityLevel.TRUSTED_ENVIRONMENT, true, true, false)
        assertTrue(requirements.accepts(valid, true))
        assertFalse(requirements.accepts(valid, null))
        assertFalse(requirements.accepts(valid, false))
        for (key in listOf(
            KeyDescription.UNKNOWN,
            valid.copy(requiresAuthentication = false),
            valid.copy(invalidatedByBiometricEnrollment = false),
            valid.copy(allowsDeviceCredentials = true),
            valid.copy(allowsDeviceCredentials = null),
            valid.copy(securityLevel = KeySecurityLevel.SOFTWARE),
            valid.copy(securityLevel = null)
        )) {
            assertFalse(requirements.accepts(key, true))
        }
        val baseline = requirements.copy(hardware = false, unlocked = false, biometricOnly = false)
        assertTrue(baseline.accepts(valid.copy(securityLevel = KeySecurityLevel.SOFTWARE), null))
        assertFalse(baseline.accepts(valid.copy(allowsDeviceCredentials = true), null))
    }

    @Test
    fun `unlock receipts are generation specific and removed during single and bulk erasure`() {
        val dir = scratch.newFolder("receipts")
        val receipts = UnlockReceipts(dir)
        val first = byteArrayOf(1, 2)
        val replacement = byteArrayOf(3, 4)
        assertFalse(receipts.matches(null, first))
        receipts.record(null, first) {}
        receipts.record("named", replacement) {}
        assertTrue(receipts.matches(null, first))
        assertFalse(receipts.matches(null, replacement))
        assertFalse(receipts.matches("named", first))
        receipts.delete(null)
        assertFalse(receipts.matches(null, first))
        assertTrue(receipts.matches("named", replacement))
        val marker = dir.listFiles()!!.single()
        marker.copyTo(File(dir, marker.name + ".tmp"))
        marker.writeBytes(byteArrayOf(1))
        assertFalse(receipts.matches("named", replacement))
        val unrelated = File(dir, "biometric_unlock.notes").apply { writeText("keep") }
        receipts.deleteAll()
        assertEquals(listOf(unrelated), dir.listFiles()!!.toList())
    }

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
            " \uFEFF ",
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
    fun `legacy aliases can still read EC and X-Wing records without accepting paths`() {
        assumeTrue("Requires Android-style filenames", File.separatorChar == '/')
        val legacy = scratch.newFolder("legacy")
        val current = scratch.newFolder("current")
        for (alias in listOf("a\\b", "a\nb", "a\u007fb")) {
            val name = Constants.ecWrappedFilename(alias)
            File(legacy, name).writeText("legacy")
            assertFalse(safeKeyFilename(name))
            assertEquals("legacy", findEcFile(name, current, legacy)?.readText())
            File(current, name).writeText("current")
            assertEquals("current", findEcFile(name, current, legacy)?.readText())

            val record = File(current, legacyXWingRecordFilename(alias)!!)
            assertEquals(setOf(alias), xWingAliasesFrom(emptySet(), listOf(record)))
        }
        for (name in listOf(".", "..", "../other", "a/b", "a\u0000b", "a".repeat(252))) {
            assertFalse(safeStoredKeyFilename(name))
            assertNull(findEcFile(name, current, legacy))
        }
    }

    @Test
    fun `bulk cleanup only wipes managed EC records and temporary files`() {
        val dir = scratch.newFolder("keys")
        for (alias in listOf(null, "example", "a.b")) {
            for (name in listOf(Constants.ecWrappedFilename(alias), Constants.ecPubFilename(alias))) {
                File(dir, name).writeText("key")
                File(dir, "$name.tmp").writeText("staged")
            }
        }
        val unrelated = File(dir, "biometric_ec_public.bin").apply { writeText("keep") }
        val other = File(dir, "biometric_ec_wrapped_notes.txt").apply { writeText("notes") }
        deleteAllEcFiles(dir)
        assertEquals(setOf(unrelated, other), dir.listFiles()!!.toSet())
        assertEquals("keep", unrelated.readText())
        assertEquals("notes", other.readText())
    }

    @Test
    fun `bulk X-Wing cleanup wipes managed records, indexes, and temp files without following symlinks`() {
        val dir = scratch.newFolder("xwing")
        val record = File(dir, xWingRecordFilename("alice")).apply { writeBytes(ByteArray(64) { 0x42 }) }
        val recordTmp = File(dir, "${record.name}.tmp").apply { writeBytes(ByteArray(64) { 0x43 }) }
        val legacyDefault = File(dir, legacyXWingRecordFilename(null)!!).apply { writeText("legacy-default") }
        val legacyNamed = File(dir, legacyXWingRecordFilename("bob")!!).apply { writeText("legacy-bob") }
        val index = File(dir, xWingIndexFilename("alice")).apply { writeText("biometric_key_alice") }
        val indexTmp = File(dir, "${index.name}.tmp").apply { writeText("biometric_key_alice") }
        val unrelated = File(dir, "biometric_xwing_notes.txt").apply { writeText("keep") }

        val target = if (File.separatorChar == '/') {
            File(dir, "other").apply { writeText("keep-target") }
        } else null
        val link = if (target != null) {
            File(dir, xWingRecordFilename("link")).also {
                Files.createSymbolicLink(it.toPath(), target.toPath())
            }
        } else null

        deleteAllXWingFiles(dir)

        val expected = listOfNotNull(unrelated, target, link).toSet()
        assertEquals(expected, dir.listFiles()!!.toSet())
        assertFalse(record.exists())
        assertFalse(recordTmp.exists())
        assertFalse(legacyDefault.exists())
        assertFalse(legacyNamed.exists())
        assertFalse(index.exists())
        assertFalse(indexTmp.exists())
        assertEquals("keep", unrelated.readText())
        if (target != null && link != null) {
            assertTrue(Files.isSymbolicLink(link.toPath()))
            assertEquals("keep-target", target.readText())
        }
    }

    @Test
    fun `lookup and cleanup never follow symlinks to other app files`() {
        assumeTrue("Requires POSIX symlinks", File.separatorChar == '/')
        val dir = scratch.newFolder("keys")
        val unrelated = File(dir, "other").apply { writeText("keep") }
        val link = File(dir, Constants.ecPubFilename("link"))
        Files.createSymbolicLink(link.toPath(), unrelated.toPath())
        assertThrows(IllegalArgumentException::class.java) { findEcFile(link.name, dir, dir) }
        deleteAllEcFiles(dir)
        assertEquals("keep", unrelated.readText())
    }

    @Test
    fun `hex ciphertext requires complete byte pairs of ASCII digits`() {
        assertArrayEquals(byteArrayOf(0, 26, -1), FormatUtils.hexToBytes("001afF"))
        for (invalid in listOf("1", "abc", "+1", "-0", "gg", "０１", "0 ")) {
            assertThrows(IllegalArgumentException::class.java) { FormatUtils.hexToBytes(invalid) }
        }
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
    fun `unlockedDeviceRequired needs a lock screen on Android 12 to 14 only`() {
        for (isDeviceSecure in listOf(true, false)) {
            for (sdk in listOf(23, 27)) {
                assertEquals(BiometricError.NOT_SUPPORTED, unlockedDeviceRequiredFailure(sdk, isDeviceSecure)?.code)
            }
            for (sdk in listOf(28, 30, 35, 37)) assertNull(unlockedDeviceRequiredFailure(sdk, isDeviceSecure))
        }
        for (sdk in 31..34) {
            assertNull(unlockedDeviceRequiredFailure(sdk, isDeviceSecure = true))
            val failure = unlockedDeviceRequiredFailure(sdk, isDeviceSecure = false)
            assertEquals(BiometricError.PASSCODE_NOT_SET, failure?.code)
            assertNull(failure?.publicKey)
        }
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

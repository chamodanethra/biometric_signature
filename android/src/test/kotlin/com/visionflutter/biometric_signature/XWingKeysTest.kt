package com.visionflutter.biometric_signature

import java.io.File
import java.io.IOException
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class XWingKeysTest {
    @get:Rule val scratch = TemporaryFolder()

    private val rawPublicKey = ByteArray(X_WING_PUBLIC_KEY_BYTES) { (it * 7).toByte() }
    private val iv = ByteArray(XWingRecord.IV_BYTES) { (0xA0 + it).toByte() }
    private val sealedSeed = ByteArray(XWingRecord.SEALED_SEED_BYTES) { (0x10 + it).toByte() }

    @Test
    fun `the sizes are X-Wing's`() {
        assertEquals(32, X_WING_SEED_BYTES)
        assertEquals(1216, X_WING_PUBLIC_KEY_BYTES)
        assertEquals(1120, X_WING_CIPHERTEXT_BYTES)
        assertEquals(9728, X_WING_PUBLIC_KEY_BITS)
        assertEquals(1136, HpkeXWing.MINIMUM_PAYLOAD_BYTES)
    }

    @Test
    fun `the SubjectPublicKeyInfo is the X-Wing OID around the raw key`() {
        val spki = xWingSpki(rawPublicKey)
        assertEquals(24 + X_WING_PUBLIC_KEY_BYTES, spki.size)
        // SEQUENCE(1236) { SEQUENCE(13) { OID 1.3.6.1.4.1.62253.25722 }, BIT STRING(1217) { 0 unused bits, key } }
        assertEquals(
            "308204d4300d060b2b0601040183e62d81c87a038204c100",
            spki.copyOfRange(0, 24).joinToString("") { "%02x".format(it) }
        )
        assertArrayEquals(rawPublicKey, spki.copyOfRange(24, spki.size))
        assertArrayEquals(rawPublicKey, xWingRawPublicKey(spki))
    }

    @Test
    fun `only an exact X-Wing SubjectPublicKeyInfo is taken apart`() {
        val spki = xWingSpki(rawPublicKey)
        assertNull(xWingRawPublicKey(spki.copyOfRange(0, spki.size - 1)))
        assertNull(xWingRawPublicKey(spki + 0))
        // Another OID.
        assertNull(xWingRawPublicKey(spki.clone().also { it[18] = 0x7B }))
        assertNull(xWingRawPublicKey(rawPublicKey))
        assertThrows(IllegalArgumentException::class.java) { xWingSpki(ByteArray(1215)) }
    }

    @Test
    fun `the public key object reports what the plugin reports`() {
        val key = XWingPublicKey(rawPublicKey)
        assertEquals("X-Wing", key.algorithm)
        assertEquals("X.509", key.format)
        assertArrayEquals(xWingSpki(rawPublicKey), key.encoded)
    }

    @Test
    fun `a record survives encoding`() {
        val record = XWingRecord(rawPublicKey, iv, sealedSeed)
        val decoded = XWingRecord.decode(record.encode())
        assertNotNull(decoded)
        assertArrayEquals(rawPublicKey, decoded!!.rawPublicKey)
        assertArrayEquals(iv, decoded.iv)
        assertArrayEquals(sealedSeed, decoded.sealedSeed)
        assertArrayEquals(xWingSpki(rawPublicKey), decoded.spki)
        assertArrayEquals(record.associatedData, decoded.associatedData)
        assertEquals(5 + 1216 + 12 + 48, record.encode().size)
        assertEquals("BSXW", String(record.encode(), 0, 4, Charsets.US_ASCII))
    }

    @Test
    fun `anything but a whole record of this version is no record`() {
        val encoded = XWingRecord(rawPublicKey, iv, sealedSeed).encode()
        assertNull(XWingRecord.decode(ByteArray(0)))
        assertNull(XWingRecord.decode(encoded.copyOfRange(0, encoded.size - 1)))
        assertNull(XWingRecord.decode(encoded + 0))
        assertNull(XWingRecord.decode(encoded.clone().also { it[0] = 'X'.code.toByte() }))
        assertNull(XWingRecord.decode(encoded.clone().also { it[4] = 2 }))
    }

    @Test
    fun `the associated data covers the header and the public key, and nothing else`() {
        val record = XWingRecord(rawPublicKey, iv, sealedSeed)
        assertEquals(32, record.associatedData.size)
        assertArrayEquals(record.associatedData, XWingRecord.associatedData(rawPublicKey))
        // Another IV or seed: the same binding.
        assertArrayEquals(
            record.associatedData,
            XWingRecord(rawPublicKey, ByteArray(12), ByteArray(48)).associatedData
        )
        // Another public key: another binding.
        val other = rawPublicKey.clone().also { it[1215] = (it[1215] + 1).toByte() }
        assertFalse(record.associatedData.contentEquals(XWingRecord.associatedData(other)))
    }

    @Test
    fun `a record needs parts of the right size`() {
        assertThrows(IllegalArgumentException::class.java) { XWingRecord(ByteArray(1215), iv, sealedSeed) }
        assertThrows(IllegalArgumentException::class.java) { XWingRecord(rawPublicKey, ByteArray(11), sealedSeed) }
        assertThrows(IllegalArgumentException::class.java) { XWingRecord(rawPublicKey, iv, ByteArray(47)) }
    }

    @Test
    fun `X-Wing names are never taken for signing or master key names`() {
        // KeyManager lists and deletes keystore aliases by these prefixes.
        for (alias in listOf(null, "a", "key", "master_key", "xwing_key")) {
            val wrapAlias = xWingWrapKeyAlias(alias)
            assertTrue(isXWingKeyAlias(wrapAlias))
            assertFalse(wrapAlias.startsWith(Constants.KEY_ALIAS_PREFIX))
            assertFalse(wrapAlias.startsWith(Constants.MASTER_KEY_ALIAS_PREFIX))
            assertFalse(wrapAlias == Constants.biometricKeyAlias(alias))
            assertFalse(wrapAlias == Constants.masterKeyAlias(alias))
            assertFalse(isXWingKeyAlias(Constants.biometricKeyAlias(alias)))
            assertFalse(isXWingKeyAlias(Constants.masterKeyAlias(alias)))
            assertTrue(xWingRecordFilename(alias).startsWith(X_WING_RECORD_FILE_PREFIX))
            assertFalse(xWingRecordFilename(alias).startsWith("biometric_ec_"))
        }
        assertEquals("biometric_xwing_key", legacyXWingWrapKeyAlias(null))
        assertEquals("biometric_xwing_key_vault", legacyXWingWrapKeyAlias("vault"))
        assertEquals("biometric_xwing.bin", legacyXWingRecordFilename(null))
        assertEquals("biometric_xwing_vault.bin", legacyXWingRecordFilename("vault"))
        assertTrue(isXWingKeyAlias(legacyXWingWrapKeyAlias("vault")))
        assertTrue(isXWingKeyAlias(xWingBindingAlias("vault")))
    }

    @Test
    fun `files stay bounded and separate from legacy names even for unusual aliases`() {
        val aliases = listOf(null, "", "null", "default", "a/b", "a", "ä".repeat(512), "a/../b", "🦋")
        val files = aliases.map(::xWingRecordFilename)
        assertEquals(aliases.size, files.toSet().size)
        for (file in files) {
            assertTrue(safeKeyFilename(file))
            assertTrue(isXWingRecordFile(file))
            assertTrue(isXWingRecordFile("$file.tmp"))
            assertFalse(file.startsWith("biometric_xwing_"))
        }
        assertFalse(isXWingRecordFile("biometric_xwing_other.json"))
        assertNull(legacyXWingRecordFilename("a/b"))
        assertNull(legacyXWingRecordFilename("ä".repeat(512)))
        assertNull(legacyXWingRecordFilename("a\u0000b"))
        assertFalse(safeKeyFilename(Constants.ecWrappedFilename("a/b")))
    }

    @Test
    fun `binding authenticates the exact encrypted record signer alias and generation`() {
        val key = SecretKeySpec(ByteArray(32) { it.toByte() }, "HmacSHA256")
        val signer = byteArrayOf(1, 2, 3)
        val record = XWingRecord(rawPublicKey, iv, sealedSeed)
        val bytes = record.encode() + record.bindingTag(key, null, signer)
        assertArrayEquals(rawPublicKey, verifiedXWingRecord(bytes, key, null, signer).rawPublicKey)
        for (index in listOf(0, 4, 5, 1220, 1221, 1233, 1280, bytes.lastIndex)) {
            val changed = bytes.clone().also { it[index] = (it[index] + 1).toByte() }
            assertThrows(InvalidXWingKey::class.java) { verifiedXWingRecord(changed, key, null, signer) }
        }
        for (other in listOf(null, bytes.copyOf(bytes.size - 1), bytes + 1, record.encode())) {
            assertThrows(InvalidXWingKey::class.java) { verifiedXWingRecord(other, key, null, signer) }
        }
        assertThrows(InvalidXWingKey::class.java) { verifiedXWingRecord(bytes, key, "", signer) }
        assertThrows(InvalidXWingKey::class.java) { verifiedXWingRecord(bytes, key, null, signer + 1) }
        val otherKey = SecretKeySpec(ByteArray(32), "HmacSHA256")
        assertThrows(InvalidXWingKey::class.java) { verifiedXWingRecord(bytes, otherKey, null, signer) }
    }

    @Test
    fun `every incomplete combination fails closed including orphaned and interrupted keys`() {
        // signer, current wrap key, legacy wrap key, current file, legacy file, marker
        for (mask in 0..63) {
            fun bit(n: Int) = (mask and (1 shl n)) != 0
            fun state() = xWingState(bit(4), bit(3), bit(2), bit(1), bit(0)) { bit(5) }
            when (mask) {
                0b000000, 0b100000 -> assertEquals(XWingState.ABSENT, state())
                0b101010, 0b101110 -> assertEquals(XWingState.LEGACY, state())
                0b101011 -> assertEquals(XWingState.RECOVERABLE, state())
                0b110101, 0b101101, 0b101111 -> assertEquals(XWingState.BOUND, state())
                else -> assertThrows("mask=$mask", InvalidXWingKey::class.java) { state() }
            }
        }
        assertEquals(BiometricError.KEY_INVALIDATED, ErrorMapper.mapToBiometricError(InvalidXWingKey()))
        assertEquals(BiometricError.NOT_AVAILABLE, ErrorMapper.mapToBiometricError(XWingAccessException(Exception())))
    }

    @Test
    fun `a failed staging write cannot reach signer replacement`() {
        val target = File(scratch.root, "unavailable/record.bin")
        val record = XWingRecord(rawPublicKey, iv, sealedSeed)
        assertThrows(IOException::class.java) {
            target.stageXWingRecord(record) { error("signer replacement started") }
        }
    }

    @Test
    fun `staging reserves the tag deletes abandoned data and only publishes a complete record`() {
        val target = scratch.newFile("record.bin")
        val temp = File(scratch.root, "record.bin.tmp")
        val old = byteArrayOf(5, 6, 7)
        val record = XWingRecord(rawPublicKey, iv, sealedSeed)
        val tag = ByteArray(X_WING_TAG_BYTES) { it.toByte() }
        target.writeBytes(old)
        assertThrows(IllegalStateException::class.java) {
            target.stageXWingRecord(record) { error("signer unavailable") }
        }
        assertArrayEquals(old, target.readBytes())
        assertFalse(temp.exists())
        var directorySynced = false
        target.stageXWingRecord(record, syncDirectory = { directory ->
            assertEquals(scratch.root, directory)
            assertArrayEquals(record.encode() + tag, target.readBytes())
            assertFalse(temp.exists())
            directorySynced = true
        }) {
            assertArrayEquals(old, target.readBytes())
            assertArrayEquals(record.encode() + ByteArray(X_WING_TAG_BYTES), temp.readBytes())
            tag
        }
        assertArrayEquals(record.encode() + tag, target.readBytes())
        assertFalse(temp.exists())
        assertTrue(directorySynced)
    }

    @Test
    fun `a failed directory sync aborts the commit before the marker can be imported`() {
        val target = File(scratch.root, "record.bin")
        val record = XWingRecord(rawPublicKey, iv, sealedSeed)
        val tag = ByteArray(X_WING_TAG_BYTES)
        assertThrows(IOException::class.java) {
            target.stageXWingRecord(record, syncDirectory = {
                assertArrayEquals(record.encode() + tag, target.readBytes())
                throw IOException("Directory sync failed")
            }) { tag }
            error("binding import reached")
        }
    }

    @Test
    fun `inventory lists actual X-Wing remnants and ignores stale or mismatched index entries`() {
        val longAlias = "a/b" + "ä".repeat(512)
        val files = mutableListOf<File>()
        fun index(alias: String?, content: String? = alias) {
            val name = xWingIndexFilename(alias)
            assertTrue(safeKeyFilename(name))
            assertTrue(isXWingIndexFile(name))
            val file = scratch.newFile(name)
            file.writeText(Constants.biometricKeyAlias(content))
            files.add(file)
        }
        index(null)
        index("")
        index(longAlias)
        index("known")
        index("stale")
        index("mismatch", "untrusted")
        files.add(scratch.newFile(xWingRecordFilename(longAlias)))
        files.add(scratch.newFile(legacyXWingRecordFilename("preview")!!))
        files.add(scratch.newFile("${legacyXWingRecordFilename("tmp")}.tmp"))
        val keys = listOf(
            Constants.biometricKeyAlias("known"),
            xWingBindingAlias("known"),
            Constants.biometricKeyAlias("signer"),
            legacyXWingWrapKeyAlias("legacy"),
            xWingWrapKeyAlias(null),
            xWingBindingAlias(""),
            xWingBindingAlias("mismatch"),
            xWingBindingAlias("untrusted")
        )
        assertEquals(listOf(null, "", longAlias, "known", "legacy", "preview", "signer"), userAliasesFrom(keys, files))
        assertEquals(listOf(longAlias, "preview"), userAliasesFrom(emptyList(), files))
        assertEquals(listOf(null), userAliasesFrom(listOf(legacyXWingWrapKeyAlias(null))))
        assertEquals(listOf(null), userAliasesFrom(emptyList(), listOf(scratch.newFile(legacyXWingRecordFilename(null)!!))))
    }

    @Test
    fun `deletion reports a failed removal and tolerates an already absent file`() {
        val parent = scratch.newFolder()
        val child = File(parent, "record.bin")
        child.writeBytes(byteArrayOf(1))
        assertThrows(IOException::class.java) { parent.deleteIfPresent() }
        child.deleteIfPresent()
        child.deleteIfPresent()
        assertFalse(child.exists())
    }

    @Test
    fun `a payload shorter than an encapsulated key and a tag is invalid input`() {
        requireXWingPayload(ByteArray(1136))
        requireXWingPayload(ByteArray(5000))
        for (size in listOf(0, 1, 81, 1120, 1135)) {
            val error = assertThrows(XWingPayloadException::class.java) { requireXWingPayload(ByteArray(size)) }
            // What ErrorMapper turns into INVALID_INPUT.
            assertEquals(BiometricError.INVALID_INPUT, ErrorMapper.mapToBiometricError(error))
        }
    }
}

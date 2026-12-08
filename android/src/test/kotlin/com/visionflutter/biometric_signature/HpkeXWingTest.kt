package com.visionflutter.biometric_signature

import java.io.File
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assume.assumeTrue
import org.junit.Test

/**
 * The HPKE layer above the X-Wing KEM, against payloads sealed by Go,
 * CryptoKit and Bouncy Castle. Each recorded case carries the KEM shared
 * secret of its payload, so this needs no native code: the KEM itself is
 * tested where it can run (the examples' `native_xwing_test.dart`, and on a
 * device).
 */
class HpkeXWingTest {
    private fun hex(text: String): ByteArray =
        ByteArray(text.length / 2) { text.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    private fun toHex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    /** One sealed payload of a fixture file. */
    private class Case(val generator: String, fields: Map<String, String>) {
        val info: String = fields.getValue("info")
        val plaintext: String = fields.getValue("plaintext")
        val payload: String = fields.getValue("payload")
        val sharedSecret: String = fields.getValue("sharedSecret")
    }

    /**
     * The cases of the examples' fixture files. They are flat objects of hex
     * strings, which a regular expression reads well enough to spare this
     * module a JSON dependency. The files aren't part of the published
     * package, so outside this repository the tests that need them skip.
     */
    private fun cases(): List<Case> {
        val directory = File("../example/packages/examples_shared/test/fixtures/xwing")
        assumeTrue("the X-Wing fixtures are not part of this checkout", directory.isDirectory)
        val field = Regex("\"(\\w+)\"\\s*:\\s*\"([0-9a-f]*)\"")
        return listOf("go", "apple", "bouncy_castle").flatMap { generator ->
            val text = File(directory, "${generator}_vectors.json").readText()
            Regex("\\{[^{}]*\"payload\"[^{}]*\\}").findAll(text).map { block ->
                Case(generator, field.findAll(block.value).associate { it.groupValues[1] to it.groupValues[2] })
            }.toList().also { assertEquals(generator, 4, it.size) }
        }
    }

    @Test
    fun `the key schedule matches the HPKE post-quantum vector for X-Wing`() {
        // draft-ietf-hpke-pq, KEM 0x647a with HKDF-SHA256. Its AEAD is
        // ChaCha20-Poly1305 (3), whose key and nonce lengths are AES-256-GCM's:
        // the schedule differs only in the identifier it mixes in.
        val keys = HpkeXWing.keySchedule(
            sharedSecret = hex("b90cf181d95351d1091569487caaf6c3434eeb181a2c4c04631980ce139afa67"),
            info = hex("34663634363532303666366532303631323034373732363536333639363136653230353537323665"),
            aeadId = 3
        )
        assertEquals("4a4c042267e8ec360c83b2baf0d5e3dcca73a86531cdf67ec41d95bccfe12387", toHex(keys.key))
        assertEquals("5ddfaaee10a4dfd0d8e1b49f", toHex(keys.baseNonce))
    }

    @Test
    fun `every identifier and the info change the keys`() {
        val secret = ByteArray(32) { it.toByte() }
        val base = HpkeXWing.keySchedule(secret, ByteArray(0))
        assertArrayEquals(base.key, HpkeXWing.keySchedule(secret, ByteArray(0)).key)
        for (other in listOf(
            HpkeXWing.keySchedule(secret, ByteArray(0), kemId = 0x0020),
            HpkeXWing.keySchedule(secret, ByteArray(0), kdfId = 0x0002),
            HpkeXWing.keySchedule(secret, ByteArray(0), aeadId = 0x0003),
            HpkeXWing.keySchedule(secret, byteArrayOf(1))
        )) {
            assertFalse(base.key.contentEquals(other.key))
            assertFalse(base.baseNonce.contentEquals(other.baseNonce))
        }
        // Clearing the keys clears them.
        base.wipe()
        assertArrayEquals(ByteArray(32), base.key)
        assertArrayEquals(ByteArray(12), base.baseNonce)
    }

    @Test
    fun `opens what Go, CryptoKit and Bouncy Castle sealed`() {
        for (case in cases()) {
            val plaintext = HpkeXWing.open(hex(case.sharedSecret), hex(case.info), hex(case.payload))
            assertEquals(case.generator, case.plaintext, toHex(plaintext))
        }
    }

    @Test
    fun `a payload does not open with another info, secret or a changed byte`() {
        for (case in cases()) {
            val secret = hex(case.sharedSecret)
            val info = hex(case.info)
            val payload = hex(case.payload)
            val failures = listOf(
                { HpkeXWing.open(secret, info + 1, payload) },
                { HpkeXWing.open(secret.clone().also { it[0] = (it[0] + 1).toByte() }, info, payload) },
                // The last byte of the tag.
                { HpkeXWing.open(secret, info, payload.clone().also { it[it.size - 1] = (it[it.size - 1] + 1).toByte() }) },
                // The first byte after the encapsulated key: ciphertext, or tag
                // if the plaintext is empty.
                { HpkeXWing.open(secret, info, payload.clone().also { it[1120] = (it[1120] + 1).toByte() }) }
            )
            for (failure in failures) {
                val error = assertThrows(case.generator, XWingPayloadException::class.java) { failure() }
                assertEquals(BiometricError.INVALID_INPUT, ErrorMapper.mapToBiometricError(error))
            }
        }
    }

    @Test
    fun `a payload too short to hold a tag is rejected before any key is derived`() {
        assertThrows(XWingPayloadException::class.java) {
            HpkeXWing.open(ByteArray(32), ByteArray(0), ByteArray(1135))
        }
    }
}

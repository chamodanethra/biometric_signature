package com.visionflutter.biometric_signature

import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.spec.ECGenParameterSpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class KeyAlgorithmTest {
    /**
     * A SubjectPublicKeyInfo shaped like an ML-DSA key: the algorithm OID
     * `2.16.840.1.101.3.4.3.<oidSuffix>` with no parameters, then a BIT
     * STRING of [keyBytes] bytes.
     */
    private fun mlDsaSpki(oidSuffix: Int, keyBytes: Int): ByteArray {
        val algorithm = byteArrayOf(
            0x30, 0x0B, 0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, oidSuffix.toByte()
        )
        val bitStringLength = keyBytes + 1
        val bitString = byteArrayOf(0x03, 0x82.toByte(), (bitStringLength shr 8).toByte(), bitStringLength.toByte(), 0x00) +
            ByteArray(keyBytes) { it.toByte() }
        val contentLength = algorithm.size + bitString.size
        return byteArrayOf(0x30, 0x82.toByte(), (contentLength shr 8).toByte(), contentLength.toByte()) +
            algorithm + bitString
    }

    /** A keystore ML-DSA key as the JCA shows it: it only names its family. */
    private fun mlDsaKey(spki: ByteArray, algorithm: String = "ML-DSA") = object : PublicKey {
        override fun getAlgorithm() = algorithm
        override fun getFormat() = "X.509"
        override fun getEncoded() = spki
    }

    private fun rsaKey(bits: Int): PublicKey =
        KeyPairGenerator.getInstance("RSA").apply { initialize(bits) }.generateKeyPair().public

    private fun ecKey(curve: String): PublicKey =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair().public

    @Test
    fun `every signature type has its own keystore parameters`() {
        assertEquals(
            KeyAlgorithmSpec("RSA", rsaKeySizeBits = 2048, digest = "SHA-256", strongBoxEligible = true, supportsDecryption = true),
            keyAlgorithmSpecFor(KeyType.RSA2048)
        )
        assertEquals(
            KeyAlgorithmSpec("EC", ecCurve = "secp256r1", digest = "SHA-256", strongBoxEligible = true, supportsDecryption = true),
            keyAlgorithmSpecFor(KeyType.ECDSA_P256)
        )
        assertEquals(
            KeyAlgorithmSpec("RSA", rsaKeySizeBits = 3072, digest = "SHA-256", supportsDecryption = true),
            keyAlgorithmSpecFor(KeyType.RSA3072)
        )
        assertEquals(
            KeyAlgorithmSpec("EC", ecCurve = "secp384r1", digest = "SHA-384"),
            keyAlgorithmSpecFor(KeyType.ECDSA_P384)
        )
        assertEquals(KeyAlgorithmSpec("ML-DSA-65", minSdk = 37), keyAlgorithmSpecFor(KeyType.ML_DSA65))
        assertEquals(KeyAlgorithmSpec("ML-DSA-87", minSdk = 37), keyAlgorithmSpecFor(KeyType.ML_DSA87))
    }

    @Test
    fun `only RSA-2048 and P-256 may ask for StrongBox`() {
        val eligible = KeyType.values().filter { keyAlgorithmSpecFor(it).strongBoxEligible }
        assertEquals(listOf(KeyType.RSA2048, KeyType.ECDSA_P256), eligible)
    }

    @Test
    fun `P-384 and ML-DSA keys cannot decrypt`() {
        val decrypting = KeyType.values().filter { keyAlgorithmSpecFor(it).supportsDecryption }
        assertEquals(listOf(KeyType.RSA2048, KeyType.ECDSA_P256, KeyType.RSA3072), decrypting)
    }

    @Test
    fun `only the ML-DSA specs are ML-DSA and only the RSA specs are RSA`() {
        assertEquals(
            listOf(KeyType.ML_DSA65, KeyType.ML_DSA87),
            KeyType.values().filter { keyAlgorithmSpecFor(it).isMlDsa }
        )
        assertEquals(
            listOf(KeyType.RSA2048, KeyType.RSA3072),
            KeyType.values().filter { keyAlgorithmSpecFor(it).isRsa }
        )
    }

    @Test
    fun `ML-DSA needs Android 17, a KeyMint 5 TEE and the provider's generator`() {
        assertTrue(mlDsaSupported(37, keystoreFeatureOk = true, providerHasGenerator = true))
        assertTrue(mlDsaSupported(38, keystoreFeatureOk = true, providerHasGenerator = true))
        assertFalse(mlDsaSupported(36, keystoreFeatureOk = true, providerHasGenerator = true))
        assertFalse(mlDsaSupported(37, keystoreFeatureOk = false, providerHasGenerator = true))
        assertFalse(mlDsaSupported(37, keystoreFeatureOk = true, providerHasGenerator = false))
    }

    @Test
    fun `RSA and EC keys report their algorithm and size`() {
        assertEquals(PublicKeyDescription("RSA", 2048), describePublicKey(rsaKey(2048)))
        assertEquals(PublicKeyDescription("RSA", 3072), describePublicKey(rsaKey(3072)))
        assertEquals(PublicKeyDescription("EC", 256), describePublicKey(ecKey("secp256r1")))
        assertEquals(PublicKeyDescription("EC", 384), describePublicKey(ecKey("secp384r1")))
    }

    @Test
    fun `every key the plugin creates has a key type, and nothing else does`() {
        assertEquals(KeyType.RSA2048, keyTypeOf(rsaKey(2048)))
        assertEquals(KeyType.RSA3072, keyTypeOf(rsaKey(3072)))
        assertEquals(KeyType.ECDSA_P256, keyTypeOf(ecKey("secp256r1")))
        assertEquals(KeyType.ECDSA_P384, keyTypeOf(ecKey("secp384r1")))
        assertEquals(KeyType.ML_DSA65, keyTypeOf(mlDsaKey(mlDsaSpki(0x12, 1952))))
        assertEquals(KeyType.ML_DSA87, keyTypeOf(mlDsaKey(mlDsaSpki(0x13, 2592))))
        // ML-DSA-44, and sizes the plugin never generates.
        assertNull(keyTypeOf(mlDsaKey(mlDsaSpki(0x11, 1312))))
        assertNull(keyTypeOf(PublicKeyDescription("RSA", 4096)))
        assertNull(keyTypeOf(PublicKeyDescription("EC", 521)))
    }

    /** [selectKey] on a device with [types], with or without X-Wing. */
    private fun select(
        keyTypes: List<KeyType>,
        decryption: List<DecryptionAlgorithm> = emptyList(),
        types: Set<KeyType> = KeyType.values().toSet(),
        xWing: Boolean = true
    ): KeySelection? = selectKey(
        keyTypes,
        decryption,
        isKeyTypeSupported = { it in types },
        isXWingSupported = { xWing },
        decryptsClassically = { keyAlgorithmSpecFor(it).supportsDecryption }
    )

    @Test
    fun `createKeys takes the first key type of the list the device supports`() {
        val classic = setOf(KeyType.RSA2048, KeyType.ECDSA_P256, KeyType.RSA3072, KeyType.ECDSA_P384)
        val preference = listOf(KeyType.ML_DSA87, KeyType.ML_DSA65, KeyType.ECDSA_P256, KeyType.RSA2048)

        assertEquals(KeySelection(KeyType.ML_DSA87, null), select(preference))
        assertEquals(KeySelection(KeyType.ECDSA_P256, null), select(preference, types = classic))
        assertEquals(KeySelection(KeyType.RSA2048, null), select(preference, types = setOf(KeyType.RSA2048)))
        // Nothing outside the list is ever created.
        assertNull(select(listOf(KeyType.ML_DSA87, KeyType.ML_DSA65), types = classic))
        assertNull(select(emptyList()))
    }

    @Test
    fun `a decryption algorithm is the first of its list that works with the key type`() {
        val both = listOf(DecryptionAlgorithm.X_WING, DecryptionAlgorithm.CLASSICAL)
        val preference = listOf(KeyType.ML_DSA65, KeyType.ECDSA_P256)

        // X-Wing works beside every type.
        assertEquals(KeySelection(KeyType.ML_DSA65, DecryptionAlgorithm.X_WING), select(preference, both))
        // The order of the algorithms is a preference too.
        assertEquals(
            KeySelection(KeyType.ECDSA_P256, DecryptionAlgorithm.CLASSICAL),
            select(listOf(KeyType.ECDSA_P256), both.reversed())
        )
        // The key type decides first: ML-DSA-65 with X-Wing, although
        // classical decryption was preferred and P-256 could have done it.
        assertEquals(
            KeySelection(KeyType.ML_DSA65, DecryptionAlgorithm.X_WING),
            select(preference, both.reversed())
        )
    }

    @Test
    fun `a key type that can't decrypt as asked is skipped`() {
        val both = listOf(DecryptionAlgorithm.X_WING, DecryptionAlgorithm.CLASSICAL)
        val preference = listOf(KeyType.ML_DSA65, KeyType.ECDSA_P384, KeyType.ECDSA_P256)

        // Without X-Wing, ML-DSA and P-384 keys can't decrypt at all.
        assertEquals(
            KeySelection(KeyType.ECDSA_P256, DecryptionAlgorithm.CLASSICAL),
            select(preference, both, xWing = false)
        )
        assertEquals(
            KeySelection(KeyType.ECDSA_P256, DecryptionAlgorithm.CLASSICAL),
            select(preference, listOf(DecryptionAlgorithm.CLASSICAL))
        )
        // Asked to decrypt, and nothing can: no signing-only key instead.
        assertNull(select(listOf(KeyType.ML_DSA65, KeyType.ECDSA_P384), both, xWing = false))
        assertNull(select(preference, listOf(DecryptionAlgorithm.X_WING), xWing = false))
    }

    @Test
    fun `the X-Wing check is only made when the answer matters`() {
        var asked = 0
        fun pick(keyTypes: List<KeyType>, decryption: List<DecryptionAlgorithm>) = selectKey(
            keyTypes,
            decryption,
            isKeyTypeSupported = { it != KeyType.ML_DSA65 },
            isXWingSupported = { asked++; true },
            decryptsClassically = { keyAlgorithmSpecFor(it).supportsDecryption }
        )

        pick(listOf(KeyType.ECDSA_P256), emptyList())
        pick(listOf(KeyType.ECDSA_P256), listOf(DecryptionAlgorithm.CLASSICAL, DecryptionAlgorithm.X_WING))
        pick(listOf(KeyType.ML_DSA65), listOf(DecryptionAlgorithm.X_WING))
        assertEquals(0, asked)
        pick(listOf(KeyType.ECDSA_P256), listOf(DecryptionAlgorithm.X_WING))
        assertEquals(1, asked)
    }

    @Test
    fun `an ML-DSA key reports the parameter set from its encoding`() {
        assertEquals(
            PublicKeyDescription("ML-DSA-65", 15616),
            describePublicKey(mlDsaKey(mlDsaSpki(0x12, 1952)))
        )
        assertEquals(
            PublicKeyDescription("ML-DSA-87", 20736),
            describePublicKey(mlDsaKey(mlDsaSpki(0x13, 2592)))
        )
        // A provider that names the parameter set itself changes nothing.
        assertEquals(
            PublicKeyDescription("ML-DSA-87", 20736),
            describePublicKey(mlDsaKey(mlDsaSpki(0x13, 2592), algorithm = "ML-DSA-87"))
        )
    }

    @Test
    fun `an ML-DSA key with an unknown parameter set reports only the family`() {
        assertEquals(
            PublicKeyDescription("ML-DSA", null),
            describePublicKey(mlDsaKey(mlDsaSpki(0x11, 1312)))
        )
    }

    @Test
    fun `the parameter set is read from the SPKI algorithm OID`() {
        assertEquals(MlDsaParameterSet.ML_DSA_65, mlDsaParameterSetFromSpki(mlDsaSpki(0x12, 1952)))
        assertEquals(MlDsaParameterSet.ML_DSA_87, mlDsaParameterSetFromSpki(mlDsaSpki(0x13, 2592)))
        assertEquals(1974, mlDsaSpki(0x12, 1952).size)
        assertEquals(2614, mlDsaSpki(0x13, 2592).size)
    }

    @Test
    fun `other encodings have no ML-DSA parameter set`() {
        assertNull(mlDsaParameterSetFromSpki(null))
        assertNull(mlDsaParameterSetFromSpki(ByteArray(0)))
        assertNull(mlDsaParameterSetFromSpki(byteArrayOf(0x30, 0x0B, 0x06, 0x09, 0x60)))
        assertNull(mlDsaParameterSetFromSpki(mlDsaSpki(0x11, 1312)))
        assertNull(mlDsaParameterSetFromSpki(rsaKey(2048).encoded))
        assertNull(mlDsaParameterSetFromSpki(ecKey("secp384r1").encoded))
    }

    @Test
    fun `each key signs with the algorithm it was generated for`() {
        assertEquals("SHA256withRSA", jcaSignatureAlgorithmFor(PublicKeyDescription("RSA", 2048)))
        assertEquals("SHA256withRSA", jcaSignatureAlgorithmFor(PublicKeyDescription("RSA", 3072)))
        assertEquals("SHA256withECDSA", jcaSignatureAlgorithmFor(PublicKeyDescription("EC", 256)))
        assertEquals("SHA384withECDSA", jcaSignatureAlgorithmFor(PublicKeyDescription("EC", 384)))
        assertEquals("ML-DSA-65", jcaSignatureAlgorithmFor(PublicKeyDescription("ML-DSA-65", 15616)))
        assertEquals("ML-DSA-87", jcaSignatureAlgorithmFor(PublicKeyDescription("ML-DSA-87", 20736)))
        // The family name accepts either parameter set.
        assertEquals("ML-DSA", jcaSignatureAlgorithmFor(PublicKeyDescription("ML-DSA", null)))
    }

    @Test
    fun `the key mode follows the stored key's algorithm`() {
        assertEquals(KeyMode.RSA, keyModeFor("RSA", hasWrappedDecryptionKey = false))
        assertEquals(KeyMode.EC_SIGN_ONLY, keyModeFor("EC", hasWrappedDecryptionKey = false))
        assertEquals(KeyMode.HYBRID_EC, keyModeFor("EC", hasWrappedDecryptionKey = true))
        assertEquals(KeyMode.ML_DSA, keyModeFor("ML-DSA", hasWrappedDecryptionKey = false))
        assertEquals(KeyMode.ML_DSA, keyModeFor("ML-DSA-87", hasWrappedDecryptionKey = false))
        // A wrapped key left over from an earlier hybrid key doesn't change it.
        assertEquals(KeyMode.RSA, keyModeFor("RSA", hasWrappedDecryptionKey = true))
        assertNull(keyModeFor("Ed25519", hasWrappedDecryptionKey = false))
    }
}

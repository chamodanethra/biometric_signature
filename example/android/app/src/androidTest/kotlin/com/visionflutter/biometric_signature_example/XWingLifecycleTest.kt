package com.visionflutter.biometric_signature_example

import android.app.Activity
import android.app.KeyguardManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.KeyProtection
import android.util.Base64
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.visionflutter.biometric_signature.BiometricError
import com.visionflutter.biometric_signature.BiometricSignaturePlugin
import com.visionflutter.biometric_signature.CreateKeysConfig
import com.visionflutter.biometric_signature.DecryptResult
import com.visionflutter.biometric_signature.DecryptionAlgorithm
import com.visionflutter.biometric_signature.FlutterError
import com.visionflutter.biometric_signature.KeyCreationResult
import com.visionflutter.biometric_signature.KeyFormat
import com.visionflutter.biometric_signature.KeyInfo
import com.visionflutter.biometric_signature.KeyType
import com.visionflutter.biometric_signature.SignatureFormat
import com.visionflutter.biometric_signature.SignatureResult
import io.flutter.embedding.android.ExclusiveAppComponent
import io.flutter.embedding.engine.FlutterEngine
import java.io.File
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.hpke.HPKE
import org.bouncycastle.crypto.params.AsymmetricKeyParameter
import org.bouncycastle.crypto.util.PublicKeyFactory
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Exercises real AndroidKeyStore entries and files on an X-Wing-enabled
 * example build. Each test owns a distinct disposable alias. No prompts.
 */
@RunWith(AndroidJUnit4::class)
class XWingLifecycleTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private lateinit var scenario: ActivityScenario<MainActivity>
    private lateinit var engine: FlutterEngine
    private val plugin get() = engine.plugins.get(BiometricSignaturePlugin::class.java) as BiometricSignaturePlugin
    private val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private val alias = "xwing_test_${UUID.randomUUID()}"
    private val signer = "biometric_key_$alias"
    private val id = sha256(signer.toByteArray()).joinToString("") { "%02x".format(it) }
    private val marker = "biometric_xwing.binding.$id"
    private val wrap = "biometric_xwing.wrap.$id"
    private val legacyWrap = "biometric_xwing_key_$alias"
    private val directory get() = instrumentation.targetContext.noBackupFilesDir
    private val record get() = File(directory, "biometric_xwing.$id.bin")
    private val index get() = File(directory, "biometric_xwing.$id.alias")
    private val legacyRecord get() = File(directory, "biometric_xwing_$alias.bin")
    private val message = byteArrayOf(0, 1, -1, 4)

    @Before
    fun setUp() {
        scenario = ActivityScenario.launch(MainActivity::class.java)
        instrumentation.runOnMainSync { engine = FlutterEngine(instrumentation.targetContext) }
        scenario.onActivity { activity ->
            engine.activityControlSurface.attachToActivity(
                object : ExclusiveAppComponent<Activity> {
                    override fun detachFromFlutterEngine() {}
                    override fun getAppComponent(): Activity = activity
                },
                activity.lifecycle,
            )
        }
    }

    @After
    fun tearDown() {
        try {
            if (::engine.isInitialized) {
                assertTrue(await<Boolean> { plugin.deleteKeys(alias, it) })
                for (key in listOf(signer, marker, wrap, legacyWrap)) {
                    assertFalse("Leftover entry $key", store.containsAlias(key))
                }
                assertFalse(record.exists())
                assertFalse(legacyRecord.exists())
                assertFalse(index.exists())
                assertFalse(alias in aliases())
            }
        } finally {
            if (::engine.isInitialized) {
                instrumentation.runOnMainSync {
                    engine.activityControlSurface.detachFromActivity()
                    engine.destroy()
                }
            }
            if (::scenario.isInitialized) scenario.close()
        }
    }

    @Test
    fun damagedAndMissingRecordsCannotPublishOrUseAnUnverifiedKey() {
        val created = createPair()
        val payload = seal(created.decryptingPublicKey!!)
        val original = record.readBytes()
        assertArrayEquals(message, decrypt(payload).decryptedBytes)
        // Keep the framing intact. The first public-key byte alone changes.
        record.writeBytes(original.clone().apply { this[5] = (this[5].toInt() xor 1).toByte() })
        assertInvalid(payload)
        assertTrue(record.delete())
        assertInvalid(payload)
        record.writeBytes(original)
        assertArrayEquals(message, decrypt(payload).decryptedBytes)
        // Even if both primary components disappear, the marker survives.
        store.deleteEntry(wrap)
        assertInvalid(payload)
        assertTrue(record.delete())
        assertTrue(store.containsAlias(marker))
        assertInvalid(payload)
    }

    @Test
    fun anOrphanedRecordCannotDecryptOrAttachToANewSigner() {
        val payload = seal(createPair().decryptingPublicKey!!)
        store.deleteEntry(signer)
        assertInvalid(payload)
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").run {
            initialize(
                KeyGenParameterSpec.Builder(signer, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .build()
            )
            generateKeyPair()
        }
        assertInvalid(payload)
    }

    @Test
    fun anInterruptedDeletionRemainsListedUntilTheLastKeyComponentIsGone() {
        createPair()
        assertEquals(signer, index.readText())
        assertTrue(index.delete()) // An existing dev.3 pair without an index.
        assertTrue(alias in aliases())
        assertEquals(signer, index.readText())
        store.deleteEntry(signer)
        assertTrue(alias in aliases())
        store.deleteEntry(wrap)
        assertTrue(record.delete())
        assertTrue(alias in aliases()) // Binding only.
        assertEquals(false, info().isValid)
        store.deleteEntry(marker)
        assertFalse(alias in aliases()) // Index only.
        assertEquals(false, info().exists)
    }

    @Test
    fun legacyOrphansAreListedEvenWithoutAnIndex() {
        installLegacyRecord()
        assertFalse(index.exists())
        assertTrue(alias in aliases())
        store.deleteEntry(legacyWrap)
        assertTrue(alias in aliases())
        assertTrue(legacyRecord.delete())
        assertFalse(alias in aliases())
    }

    @Test
    fun anOccupiedSignerSlotWithNoPrivateKeyIsInvalidAndStillReserved() {
        store.setEntry(
            signer, KeyStore.SecretKeyEntry(SecretKeySpec(ByteArray(32), "AES")),
            KeyProtection.Builder(KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .build()
        )
        val current = info()
        assertEquals(true, current.exists)
        assertEquals(false, current.isValid)
        assertNull(info(checkValidity = false).isValid)
        assertEquals(BiometricError.KEY_ALREADY_EXISTS, create(xWing = false, failIfExists = true).code)
    }

    @Test
    fun failedStagingPreservesTheOldPair() {
        val created = createPair()
        val payload = seal(created.decryptingPublicKey!!)
        // Block each temporary file without changing either committed file.
        for (target in listOf(record, index)) {
            val temp = File(directory, "${target.name}.tmp")
            assertTrue(temp.mkdir())
            val child = File(temp, "occupied")
            try {
                child.writeBytes(byteArrayOf(1))
                assertNotEquals(BiometricError.SUCCESS, create().code)
            } finally {
                child.delete()
                temp.delete()
            }
            val unchanged = info()
            assertEquals(created.publicKey, unchanged.publicKey)
            assertEquals(created.decryptingPublicKey, unchanged.decryptingPublicKey)
            assertArrayEquals(message, decrypt(payload).decryptedBytes)
        }
    }

    /** Without a screen lock the Keystore refuses the pair that would replace this one. */
    @Test
    fun aRefusedReplacementPreservesTheOldPair() {
        val keyguard = instrumentation.targetContext.getSystemService(KeyguardManager::class.java)
        assumeFalse("This device has a screen lock", keyguard.isDeviceSecure)
        val created = createPair()
        val payload = seal(created.decryptingPublicKey!!)
        val refused = create(requireAuthentication = true)
        assertEquals(refused.error, BiometricError.PASSCODE_NOT_SET, refused.code)
        val unchanged = info()
        assertEquals(true, unchanged.isValid)
        assertEquals(created.publicKey, unchanged.publicKey)
        assertEquals(created.decryptingPublicKey, unchanged.decryptingPublicKey)
        assertArrayEquals(message, decrypt(payload).decryptedBytes)
    }

    @Test
    fun aFailedDeletionReportsFalseAndCanBeRetried() {
        createPair()
        // Preserve a nonempty directory where the plugin expects a file.
        // This produces a real deletion failure even as a privileged test user.
        assertTrue(record.delete())
        assertTrue(record.mkdir())
        val child = File(record, "occupied")
        try {
            child.writeBytes(byteArrayOf(1))
            // The underlying entries still exist. A failed read must not
            // report the key as permanently invalid or the alias as empty.
            val error = runCatching { info() }.exceptionOrNull()
            assertEquals("notAvailable", (error as? FlutterError)?.code)
            // The first call in an updated app can itself be a delete.
            assertTrue(index.delete())
            assertFalse(await<Boolean> { plugin.deleteKeys(alias, it) })
            assertTrue(record.exists())
            assertTrue(index.isFile)
            assertTrue(alias in aliases())
            assertEquals(true, info().exists)
            assertEquals(false, info().isValid)
        } finally {
            child.delete()
        }
        assertTrue(await<Boolean> { plugin.deleteKeys(alias, it) })
        assertFalse(record.exists())
        assertEquals(false, info().exists)
    }

    @Test
    fun aDevRecordIsBoundOnlyAfterItsFirstSuccessfulOpen() {
        val signingOnly = create(xWing = false)
        assertEquals(signingOnly.error, BiometricError.SUCCESS, signingOnly.code)
        val payload = installLegacyRecord()
        val before = info()
        assertEquals(signingOnly.publicKey, before.publicKey)
        assertEquals(DecryptionAlgorithm.X_WING, before.decryptionAlgorithm)
        assertTrue(before.isValid == true)
        val modified = payload.clone().apply { this[lastIndex] = (this[lastIndex].toInt() xor 1).toByte() }
        assertEquals(BiometricError.INVALID_INPUT, decrypt(modified).code)
        assertFalse(store.containsAlias(marker))
        assertTrue(legacyRecord.exists())

        val opened = decrypt(payload)
        assertEquals(opened.error, BiometricError.SUCCESS, opened.code)
        assertArrayEquals(message, opened.decryptedBytes)
        assertTrue(store.containsAlias(marker))
        assertTrue(record.isFile)
        assertFalse(legacyRecord.exists())
        val upgraded = info()
        assertEquals(before.publicKey, upgraded.publicKey)
        assertEquals(before.decryptingPublicKey, upgraded.decryptingPublicKey)
        assertArrayEquals(message, decrypt(payload).decryptedBytes)
        // A bound alias must never be mistaken for a legacy one again.
        assertTrue(record.delete())
        assertInvalid(payload)
    }

    @Test
    fun aLostLegacyUpgradeRenameIsRecoveredOnlyAfterAnAuthenticatedOpen() {
        assertEquals(BiometricError.SUCCESS, create(xWing = false).code)
        val payload = installLegacyRecord()
        val legacy = legacyRecord.readBytes()
        assertArrayEquals(message, decrypt(payload).decryptedBytes)
        val bound = record.readBytes()
        val before = info()

        // A stale legacy file must never hide a present but invalid v2.
        legacyRecord.writeBytes(legacy)
        record.writeBytes(bound.clone().apply { this[lastIndex] = (this[lastIndex].toInt() xor 1).toByte() })
        assertInvalid(payload)

        // Simulate an older build persisting its marker but losing the rename.
        assertTrue(record.delete())
        assertTrue(store.containsAlias(marker))
        val recovering = info()
        assertEquals(true, recovering.isValid)
        assertEquals(before.publicKey, recovering.publicKey)
        assertEquals(before.decryptingPublicKey, recovering.decryptingPublicKey)
        assertEquals(DecryptionAlgorithm.X_WING, recovering.decryptionAlgorithm)
        val modified = payload.clone().apply { this[lastIndex] = (this[lastIndex].toInt() xor 1).toByte() }
        assertEquals(BiometricError.INVALID_INPUT, decrypt(modified).code)
        assertFalse(record.exists())
        assertArrayEquals(legacy, legacyRecord.readBytes())
        assertArrayEquals(message, decrypt(payload).decryptedBytes)
        // An identical tag proves migration retained the original binding.
        assertArrayEquals(bound, record.readBytes())
        assertFalse(legacyRecord.exists())
        assertEquals(before.decryptingPublicKey, info().decryptingPublicKey)
    }

    /** Also run this method alone in a build with biometricSignature.xwing=false. */
    @Test
    fun recipientPublicationRequiresTheNativeEngine() {
        val created = create(xWing = false)
        assertEquals(BiometricError.SUCCESS, created.code)
        val payload = installLegacyRecord()
        val current = info()
        assertEquals(true, current.isValid)
        assertEquals(created.publicKey, current.publicKey)
        assertEquals(DecryptionAlgorithm.X_WING, current.decryptionAlgorithm)
        val installed = runCatching { System.loadLibrary("biometric_signature_xwing") }.isSuccess
        if (installed) {
            assertNotNull(current.decryptingPublicKey)
            assertArrayEquals(message, decrypt(payload).decryptedBytes)
        } else {
            assertNull(current.decryptingPublicKey)
            assertNull(info(checkValidity = false).decryptingPublicKey)
            assertEquals(BiometricError.NOT_SUPPORTED, decrypt(payload).code)
            assertEquals(BiometricError.NOT_SUPPORTED, create().code)
            assertTrue(legacyRecord.exists())
            assertFalse(record.exists())
            assertEquals(created.publicKey, info().publicKey)
        }
    }

    /** Recreate the dev.1/dev.2 file and decrypt-only AES entry independently. */
    private fun installLegacyRecord(): ByteArray {
        val random = SecureRandom()
        val seed = ByteArray(32).also(random::nextBytes)
        val recipient = XWingPrivateKeyParameters(seed).publicKeyParameters
        val header = "BSXW".toByteArray() + 1.toByte() + recipient.encoded
        val aes = SecretKeySpec(ByteArray(32).also(random::nextBytes), "AES")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, aes)
        cipher.updateAAD(sha256(header))
        val sealed = cipher.doFinal(seed)
        seed.fill(0)
        store.setEntry(
            legacyWrap, KeyStore.SecretKeyEntry(aes),
            KeyProtection.Builder(KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .build()
        )
        legacyRecord.writeBytes(header + cipher.iv + sealed)
        return seal(recipient)
    }

    private fun assertInvalid(payload: ByteArray) {
        val current = info()
        assertEquals(true, current.exists)
        assertEquals(false, current.isValid)
        assertEquals(DecryptionAlgorithm.X_WING, current.decryptionAlgorithm)
        assertNull(current.decryptingPublicKey)
        val opened = decrypt(payload)
        assertEquals(BiometricError.KEY_INVALIDATED, opened.code)
        assertNull(opened.decryptedBytes)
        val signed = await<SignatureResult> {
            plugin.createSignatureFromBytes(message, alias, null, SignatureFormat.BASE64, KeyFormat.BASE64, null, it)
        }
        assertEquals(BiometricError.KEY_INVALIDATED, signed.code)
        assertEquals(BiometricError.KEY_ALREADY_EXISTS, create(failIfExists = true).code)
    }

    private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)

    private fun create(
        xWing: Boolean = true,
        failIfExists: Boolean = false,
        requireAuthentication: Boolean = false,
    ): KeyCreationResult = await {
        val config = CreateKeysConfig(
            keyTypes = listOf(KeyType.ECDSA_P256),
            requireAuthentication = requireAuthentication,
            failIfExists = failIfExists,
            decryptionAlgorithms = if (xWing) listOf(DecryptionAlgorithm.X_WING) else emptyList()
        )
        plugin.createKeys(alias, config, KeyFormat.BASE64, null, it)
    }

    private fun createPair(): KeyCreationResult = create().also {
        assertEquals(it.error, BiometricError.SUCCESS, it.code)
        assertTrue(record.isFile)
        assertTrue(store.containsAlias(marker))
        assertTrue(store.containsAlias(wrap))
    }

    private fun info(checkValidity: Boolean = true): KeyInfo =
        await { plugin.getKeyInfo(alias, checkValidity, KeyFormat.BASE64, it) }

    private fun aliases(): List<String?> = await { plugin.listKeyAliases(it) }

    private fun seal(spki: String): ByteArray =
        seal(PublicKeyFactory.createKey(Base64.decode(spki, Base64.DEFAULT)))

    private fun seal(recipient: AsymmetricKeyParameter): ByteArray {
        val sender = HPKE(HPKE.mode_base, HPKE.kem_X_WING, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256)
            .setupBaseS(recipient, ByteArray(0))
        return sender.encapsulation + sender.seal(ByteArray(0), message)
    }

    private fun decrypt(payload: ByteArray): DecryptResult = await {
        plugin.decryptBytes(payload, alias, null, null, it)
    }

    private fun <T> await(call: ((Result<T>) -> Unit) -> Unit): T {
        val latch = CountDownLatch(1)
        val response = AtomicReference<Result<T>>()
        instrumentation.runOnMainSync {
            call {
                response.set(it)
                latch.countDown()
            }
        }
        check(latch.await(30, TimeUnit.SECONDS)) { "No plugin response" }
        return response.get().getOrThrow()
    }
}

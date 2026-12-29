package com.visionflutter.biometric_signature_example

import android.app.Activity
import android.app.KeyguardManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.visionflutter.biometric_signature.AttestationMode
import com.visionflutter.biometric_signature.BiometricError
import com.visionflutter.biometric_signature.BiometricSignaturePlugin
import com.visionflutter.biometric_signature.CreateKeysConfig
import com.visionflutter.biometric_signature.DecryptResult
import com.visionflutter.biometric_signature.DecryptionAlgorithm
import com.visionflutter.biometric_signature.KeyCreationResult
import com.visionflutter.biometric_signature.KeyFormat
import com.visionflutter.biometric_signature.KeyInfo
import com.visionflutter.biometric_signature.KeySecurityLevel
import com.visionflutter.biometric_signature.KeyType
import com.visionflutter.biometric_signature.PayloadFormat
import com.visionflutter.biometric_signature.SignatureFormat
import com.visionflutter.biometric_signature.SignatureResult
import io.flutter.embedding.android.ExclusiveAppComponent
import io.flutter.embedding.engine.FlutterEngine
import java.io.File
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Every [KeyType] against the device's real keystore, with keys that
 * need no user authentication so nothing prompts.
 *
 * A type the device supports must create a key of exactly that algorithm
 * that signs and verifies; a type it doesn't must be rejected without
 * touching the key already stored under the alias. Which ML-DSA tests run
 * therefore depends on the device: they need Android 17 and a KeyMint 5 TEE.
 *
 * Each signature is also logged under the tag `KeyTypesTest` as
 * `type|spki|payload|signature|securityLevel` (Base64), to check it with
 * another implementation off the device. logcat cuts long lines, so the
 * record is logged in parts, `type part/parts text`, to be joined in order.
 */
@RunWith(AndroidJUnit4::class)
class KeyTypesTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private lateinit var scenario: ActivityScenario<MainActivity>
    private lateinit var engine: FlutterEngine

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
        await<Boolean> { done -> plugin.deleteKeys(ALIAS) { done(it.getOrThrow()) } }
        instrumentation.runOnMainSync {
            engine.activityControlSurface.detachFromActivity()
            engine.destroy()
        }
        scenario.close()
    }

    @Test
    fun rsa2048() = createsSignsAndReports(KeyType.RSA2048, "SHA256withRSA")

    @Test
    fun ecdsaP256() = createsSignsAndReports(KeyType.ECDSA_P256, "SHA256withECDSA")

    @Test
    fun rsa3072() = createsSignsAndReports(KeyType.RSA3072, "SHA256withRSA")

    @Test
    fun ecdsaP384() = createsSignsAndReports(KeyType.ECDSA_P384, "SHA384withECDSA")

    @Test
    fun mlDsa65() = createsSignsAndReports(KeyType.ML_DSA65, "ML-DSA")

    @Test
    fun mlDsa87() = createsSignsAndReports(KeyType.ML_DSA87, "ML-DSA")

    @Test
    fun theClassicalTypesAreAlwaysSupported() {
        for (type in listOf(
            KeyType.RSA2048, KeyType.ECDSA_P256, KeyType.RSA3072, KeyType.ECDSA_P384
        )) {
            assertTrue("$type should be supported", isSupported(type))
        }
    }

    @Test
    fun hardwareOnlyPolicyRejectsSoftwareKeysAndCleansUpTheAlias() {
        val config = CreateKeysConfig(keyTypes = listOf(KeyType.ECDSA_P256), requireAuthentication = false)
        val baseline = create(config)
        assertEquals(baseline.error, BiometricError.SUCCESS, baseline.code)
        val result = create(config.copy(requireHardwareBacked = true))
        if (baseline.securityLevel == KeySecurityLevel.SOFTWARE || baseline.securityLevel == null) {
            assertEquals(result.error, BiometricError.NOT_SUPPORTED, result.code)
            assertNull(result.publicKey)
            assertEquals(false, keyInfo().exists)
        } else {
            assertEquals(result.error, BiometricError.SUCCESS, result.code)
            assertNotNull(result.securityLevel)
            assertNotEquals(KeySecurityLevel.SOFTWARE, result.securityLevel)
        }
    }

    /** An emulator has no screen lock, which Android 12 to 14 need for these keys. */
    @Test
    fun unlockedDeviceRequiredReplacesTheExistingKeyOrLeavesItAlone() {
        assumeTrue("unlockedDeviceRequired needs Android 9", Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
        val config = CreateKeysConfig(keyTypes = listOf(KeyType.ECDSA_P256), requireAuthentication = false)
        val existing = create(config)
        assertEquals(existing.error, BiometricError.SUCCESS, existing.code)

        val result = create(config.copy(unlockedDeviceRequired = true))
        val keyguard = instrumentation.targetContext.getSystemService(KeyguardManager::class.java)
        if (Build.VERSION.SDK_INT in Build.VERSION_CODES.S..Build.VERSION_CODES.UPSIDE_DOWN_CAKE &&
            !keyguard.isDeviceSecure
        ) {
            assertEquals(result.error, BiometricError.PASSCODE_NOT_SET, result.code)
            assertEquals(existing.publicKey, keyInfo().publicKey)
        } else {
            assertEquals(result.error, BiometricError.SUCCESS, result.code)
            assertNotEquals(existing.publicKey, result.publicKey)
            assertEquals(true, keyInfo(checkValidity = true).isValid)
        }
    }

    /**
     * The Keystore refuses every key that needs authentication while there is
     * no screen lock, as on an emulator. It must be asked before the key to be
     * replaced is deleted, or the alias ends up without one.
     */
    @Test
    fun aKeyNobodyCouldUnlockIsRefusedAndLeavesTheExistingKeyAlone() {
        val keyguard = instrumentation.targetContext.getSystemService(KeyguardManager::class.java)
        assumeFalse("This device has a screen lock", keyguard.isDeviceSecure)
        val p256 = CreateKeysConfig(keyTypes = listOf(KeyType.ECDSA_P256))
        val existing = create(p256.copy(requireAuthentication = false))
        assertEquals(existing.error, BiometricError.SUCCESS, existing.code)

        val refusals = KeyType.values().filter(::isSupported).map { CreateKeysConfig(keyTypes = listOf(it)) } + listOf(
            CreateKeysConfig(decryptionAlgorithms = listOf(DecryptionAlgorithm.CLASSICAL)),
            p256.copy(decryptionAlgorithms = listOf(DecryptionAlgorithm.CLASSICAL)),
            p256.copy(setInvalidatedByBiometricEnrollment = false),
            p256.copy(useDeviceCredentials = true),
            p256.copy(enforceBiometric = true),
        )
        for (config in refusals) {
            val refused = create(config)
            assertEquals("$config: ${refused.error}", BiometricError.PASSCODE_NOT_SET, refused.code)
            assertNull(refused.publicKey)
            val info = keyInfo(checkValidity = true)
            assertEquals("$config", existing.publicKey, info.publicKey)
            assertEquals(true, info.isValid)
        }
    }

    @Test
    fun theTypesStrongBoxCannotHoldAreNeverCreatedThere() {
        for (type in listOf(
            KeyType.RSA3072, KeyType.ECDSA_P384, KeyType.ML_DSA65, KeyType.ML_DSA87
        )) {
            if (!isSupported(type)) continue
            val created = create(CreateKeysConfig(keyTypes = listOf(type), requireAuthentication = false))
            assertEquals(created.error, BiometricError.SUCCESS, created.code)
            assertNotEquals("$type", KeySecurityLevel.STRONG_BOX, created.securityLevel)
        }
    }

    @Test
    fun anUnsupportedTypeIsRejectedAndLeavesTheExistingKeyAlone() {
        val unsupported = KeyType.values().firstOrNull { !isSupported(it) }
        assumeTrue("This device supports every signature type", unsupported != null)

        val existing = create(CreateKeysConfig(keyTypes = listOf(KeyType.ECDSA_P256), requireAuthentication = false))
        assertEquals(existing.error, BiometricError.SUCCESS, existing.code)

        val rejected = create(CreateKeysConfig(keyTypes = listOf(unsupported!!), requireAuthentication = false))
        assertEquals(rejected.error, BiometricError.NOT_SUPPORTED, rejected.code)
        assertNull(rejected.publicKey)

        val info = keyInfo()
        assertEquals(true, info.exists)
        assertEquals(existing.publicKey, info.publicKey)
    }

    @Test
    fun theFirstSupportedTypeOfThePreferenceListIsCreated() {
        // Strongest first: whatever this keystore has, it gives the first.
        val preference = listOf(
            KeyType.ML_DSA87, KeyType.ML_DSA65, KeyType.ECDSA_P384, KeyType.ECDSA_P256, KeyType.RSA2048
        )
        val expected = preference.first { isSupported(it) }
        val created = create(CreateKeysConfig(keyTypes = preference, requireAuthentication = false))
        assertEquals(created.error, BiometricError.SUCCESS, created.code)
        assertEquals(expected, created.keyType)
        assertEquals(expected, keyInfo().keyType)

        // An empty list asks for nothing.
        val empty = create(CreateKeysConfig(keyTypes = emptyList(), requireAuthentication = false))
        assertEquals(empty.error, BiometricError.INVALID_INPUT, empty.code)
        assertEquals(created.publicKey, keyInfo().publicKey)
    }

    @Test
    fun classicalDecryptionSkipsTheTypesThatOnlySignAndLeavesTheExistingKeyAlone() {
        val classical = listOf(DecryptionAlgorithm.CLASSICAL)
        val existing = create(CreateKeysConfig(keyTypes = listOf(KeyType.ECDSA_P256), requireAuthentication = false))
        assertEquals(existing.error, BiometricError.SUCCESS, existing.code)
        // A key that wasn't asked to decrypt reports that it doesn't.
        assertNull(existing.decryptionAlgorithm)
        assertNull(keyInfo().decryptionAlgorithm)

        // None of these can decrypt that way: nothing is created, and no
        // signing-only key takes their place.
        val rejected = create(
            CreateKeysConfig(
                keyTypes = listOf(KeyType.ECDSA_P384, KeyType.ML_DSA65, KeyType.ML_DSA87),
                requireAuthentication = false,
                decryptionAlgorithms = classical,
            )
        )
        assertEquals(rejected.error, BiometricError.NOT_SUPPORTED, rejected.code)
        assertEquals(existing.publicKey, keyInfo().publicKey)

        // With a type that can behind them, that one is created.
        val created = create(
            CreateKeysConfig(
                keyTypes = listOf(KeyType.ECDSA_P384, KeyType.RSA2048),
                requireAuthentication = false,
                decryptionAlgorithms = classical,
            )
        )
        assertEquals(created.error, BiometricError.SUCCESS, created.code)
        assertEquals(KeyType.RSA2048, created.keyType)
        assertEquals(DecryptionAlgorithm.CLASSICAL, created.decryptionAlgorithm)
        assertEquals(DecryptionAlgorithm.CLASSICAL, keyInfo().decryptionAlgorithm)
    }

    @Test
    fun anRsa3072KeyDecrypts() {
        val created = create(
            CreateKeysConfig(
                keyTypes = listOf(KeyType.RSA3072),
                requireAuthentication = false,
                decryptionAlgorithms = listOf(DecryptionAlgorithm.CLASSICAL),
            )
        )
        assertEquals(created.error, BiometricError.SUCCESS, created.code)

        val publicKey = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(created.publicKeyBytes!!))
        val ciphertext = javax.crypto.Cipher.getInstance("RSA/ECB/OAEPPadding").run {
            init(
                javax.crypto.Cipher.ENCRYPT_MODE,
                publicKey,
                javax.crypto.spec.OAEPParameterSpec(
                    "SHA-256",
                    "MGF1",
                    java.security.spec.MGF1ParameterSpec.SHA1,
                    javax.crypto.spec.PSource.PSpecified.DEFAULT,
                ),
            )
            doFinal("secret".toByteArray())
        }
        val decrypted = decrypt(ciphertext)
        assertEquals(decrypted.error, BiometricError.SUCCESS, decrypted.code)
        assertEquals("secret", decrypted.decryptedData)
    }

    /**
     * Earlier versions sealed a P-256 key's decryption key with an AES key the
     * Keystore generated. Now the AES key is imported, under the same names.
     */
    @Test
    fun aDecryptionKeySealedByAnEarlierVersionStillDecrypts() {
        val created = create(
            CreateKeysConfig(
                keyTypes = listOf(KeyType.ECDSA_P256),
                requireAuthentication = false,
                decryptionAlgorithms = listOf(DecryptionAlgorithm.CLASSICAL),
            )
        )
        assertEquals(created.error, BiometricError.SUCCESS, created.code)

        // Simulate an upgrade with only the legacy files present. Otherwise
        // the plugin correctly prefers the newly generated no-backup pair.
        val files = instrumentation.targetContext.filesDir
        val noBackup = instrumentation.targetContext.noBackupFilesDir
        val wrappedName = "biometric_ec_wrapped_$ALIAS.bin"
        val publicName = "biometric_ec_pub_$ALIAS.der"
        for (name in listOf(wrappedName, publicName)) {
            assertFalse(File(files, name).exists())
            assertTrue(File(noBackup, name).delete())
        }

        val wrapKey = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(
                KeyGenParameterSpec.Builder(
                    "biometric_master_key_$ALIAS",
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build()
            )
            generateKey()
        }
        val decryptionKey = newP256KeyPair()
        val sealed = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, wrapKey)
            iv + doFinal(decryptionKey.private.encoded)
        }
        File(files, wrappedName).writeBytes(sealed)
        File(files, publicName).writeBytes(decryptionKey.public.encoded)

        val decrypted = decrypt(eciesSeal("secret", decryptionKey.public))
        assertEquals(decrypted.error, BiometricError.SUCCESS, decrypted.code)
        assertEquals("secret", decrypted.decryptedData)
    }

    /**
     * Android 13+ attaches a KeyStoreException to a ciphertext the Keystore
     * rejects. That is neither an outage, which apps retry, nor a lost key,
     * which apps replace.
     */
    @Test
    fun aTamperedRsaCiphertextIsAnUnknownErrorAndLeavesTheKeyValid() {
        val created = create(
            CreateKeysConfig(
                keyTypes = listOf(KeyType.RSA2048),
                requireAuthentication = false,
                decryptionAlgorithms = listOf(DecryptionAlgorithm.CLASSICAL),
            )
        )
        assertEquals(created.error, BiometricError.SUCCESS, created.code)

        val publicKey = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(created.publicKeyBytes!!))
        val ciphertext = javax.crypto.Cipher.getInstance("RSA/ECB/OAEPPadding").run {
            init(
                javax.crypto.Cipher.ENCRYPT_MODE,
                publicKey,
                javax.crypto.spec.OAEPParameterSpec(
                    "SHA-256",
                    "MGF1",
                    java.security.spec.MGF1ParameterSpec.SHA1,
                    javax.crypto.spec.PSource.PSpecified.DEFAULT,
                ),
            )
            doFinal("secret".toByteArray())
        }
        val middle = ciphertext.size / 2
        ciphertext[middle] = (ciphertext[middle].toInt() xor 1).toByte()

        val rejected = decrypt(ciphertext)
        assertEquals(rejected.error, BiometricError.UNKNOWN, rejected.code)
        assertEquals(true, keyInfo(checkValidity = true).isValid)
    }

    @Test
    fun anMlDsaKeyCannotDecrypt() {
        assumeTrue("ML-DSA is not supported on this device", isSupported(KeyType.ML_DSA65))
        val created = create(CreateKeysConfig(keyTypes = listOf(KeyType.ML_DSA65), requireAuthentication = false))
        assertEquals(created.error, BiometricError.SUCCESS, created.code)

        val decrypted = decrypt(ByteArray(256) { 1 })
        assertEquals(decrypted.error, BiometricError.NOT_SUPPORTED, decrypted.code)
    }

    @Test
    fun anMlDsaKeyCanBeAttested() {
        assumeTrue("ML-DSA is not supported on this device", isSupported(KeyType.ML_DSA65))
        val created = create(
            CreateKeysConfig(
                keyTypes = listOf(KeyType.ML_DSA65),
                requireAuthentication = false,
                attestationChallenge = "attestation challenge".toByteArray(),
                // The emulator's keystore may not attest at all. That is not
                // what this test is about, so it must not fail key creation.
                attestationMode = AttestationMode.PREFERRED,
            )
        )
        assertEquals(created.error, BiometricError.SUCCESS, created.code)
        Log.i(TAG, "ML-DSA attestation: chain=${created.attestationCertificateChain?.size} " +
            "error=${created.attestationErrorCode} ${created.attestationError}")
        assumeFalse("This device did not attest the key", created.attestationCertificateChain == null)
        assertEquals(
            created.attestationCertificateChain!!.map { it.toList() },
            keyInfo().attestationCertificateChain!!.map { it!!.toList() },
        )
    }

    private fun createsSignsAndReports(
        type: KeyType,
        verifyWith: String,
    ) {
        assumeTrue("$type is not supported on this device", isSupported(type))

        val created = create(CreateKeysConfig(keyTypes = listOf(type), requireAuthentication = false))
        assertEquals(created.error, BiometricError.SUCCESS, created.code)
        assertEquals(type, created.keyType)
        assertNotNull(created.publicKeyBytes)

        val info = keyInfo(checkValidity = true)
        assertEquals(true, info.exists)
        assertEquals(true, info.isValid)
        assertEquals(type, info.keyType)
        assertEquals(created.publicKey, info.publicKey)
        assertEquals(created.securityLevel, info.securityLevel)
        assertEquals(false, info.requiresAuthentication)

        val payload = "payload for $type".toByteArray()
        val signed = await<SignatureResult> { done ->
            plugin.createSignatureFromBytes(
                payload, ALIAS, null, SignatureFormat.BASE64, KeyFormat.BASE64, null,
            ) { done(it.getOrThrow()) }
        }
        assertEquals(signed.error, BiometricError.SUCCESS, signed.code)
        assertEquals(type, signed.keyType)
        assertEquals(created.publicKey, signed.publicKey)
        val record = listOf(
            type.name,
            Base64.encodeToString(created.publicKeyBytes, Base64.NO_WRAP),
            Base64.encodeToString(payload, Base64.NO_WRAP),
            Base64.encodeToString(signed.signatureBytes, Base64.NO_WRAP),
            created.securityLevel.toString(),
        ).joinToString("|")
        val parts = record.chunked(LOG_PART_LENGTH)
        parts.forEachIndexed { index, part -> Log.i(TAG, "${type.name} ${index + 1}/${parts.size} $part") }

        // The keystore's own public key object verifies with the keystore,
        // which proves little. Rebuild the key from its encoding instead, so
        // another provider checks the signature.
        val keyAlgorithm = when (type) {
            KeyType.RSA2048, KeyType.RSA3072 -> "RSA"
            KeyType.ECDSA_P256, KeyType.ECDSA_P384 -> "EC"
            KeyType.ML_DSA65, KeyType.ML_DSA87 -> "ML-DSA"
        }
        val publicKey = try {
            KeyFactory.getInstance(keyAlgorithm).generatePublic(X509EncodedKeySpec(created.publicKeyBytes!!))
        } catch (e: Exception) {
            Log.w(TAG, "No software provider for $keyAlgorithm keys, verify $type from the log line instead: $e")
            return
        }
        val verified = Signature.getInstance(verifyWith).run {
            initVerify(publicKey)
            update(payload)
            verify(signed.signatureBytes!!)
        }
        assertTrue("$type signature does not verify with $verifyWith", verified)
    }

    private fun newP256KeyPair() = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec("secp256r1"))
        generateKeyPair()
    }

    /** Seals [text] to [recipient] the way the README tells a server to. */
    private fun eciesSeal(text: String, recipient: PublicKey): ByteArray {
        val ephemeral = newP256KeyPair()
        val secret = KeyAgreement.getInstance("ECDH").run {
            init(ephemeral.private)
            doPhase(recipient, true)
            generateSecret()
        }
        // X9.63 KDF: one SHA-256 block covers the 16-byte key and 12-byte IV.
        val derived = MessageDigest.getInstance("SHA-256").digest(secret + byteArrayOf(0, 0, 0, 1))
        val ciphertext = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(derived, 0, 16, "AES"),
                GCMParameterSpec(128, derived, 16, 12),
            )
            doFinal(text.toByteArray())
        }
        // The encoded key ends with the uncompressed point.
        return ephemeral.public.encoded.takeLast(65).toByteArray() + ciphertext
    }

    private fun isSupported(type: KeyType): Boolean =
        await<List<KeyType>> { done -> plugin.supportedKeyTypes(listOf(type)) { done(it.getOrThrow()) } }.isNotEmpty()

    private fun create(config: CreateKeysConfig): KeyCreationResult =
        await { done -> plugin.createKeys(ALIAS, config, KeyFormat.BASE64, null) { done(it.getOrThrow()) } }

    private fun keyInfo(checkValidity: Boolean = false): KeyInfo =
        await { done -> plugin.getKeyInfo(ALIAS, checkValidity, KeyFormat.BASE64) { done(it.getOrThrow()) } }

    private fun decrypt(ciphertext: ByteArray): DecryptResult =
        await { done ->
            plugin.decrypt(
                Base64.encodeToString(ciphertext, Base64.NO_WRAP), ALIAS, PayloadFormat.BASE64, null, null,
            ) { done(it.getOrThrow()) }
        }

    private val plugin: BiometricSignaturePlugin
        get() = engine.plugins.get(BiometricSignaturePlugin::class.java) as BiometricSignaturePlugin

    /** Runs [call] on the main thread and waits for the answer it passes on. */
    private fun <T> await(call: (done: (T) -> Unit) -> Unit): T {
        val latch = CountDownLatch(1)
        val answer = AtomicReference<T>()
        instrumentation.runOnMainSync {
            call { result ->
                answer.set(result)
                latch.countDown()
            }
        }
        check(latch.await(60, TimeUnit.SECONDS)) { "No answer within 60 seconds" }
        return answer.get()
    }

    private companion object {
        const val ALIAS = "key_types_test"
        const val TAG = "KeyTypesTest"

        /** Short enough for one logcat line. */
        const val LOG_PART_LENGTH = 3000
    }
}

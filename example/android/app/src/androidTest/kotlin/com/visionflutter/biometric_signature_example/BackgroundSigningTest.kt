package com.visionflutter.biometric_signature_example

import android.app.Activity
import android.app.KeyguardManager
import android.os.Build
import android.util.Base64
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.visionflutter.biometric_signature.BiometricError
import com.visionflutter.biometric_signature.BiometricSignaturePlugin
import com.visionflutter.biometric_signature.CreateKeysConfig
import com.visionflutter.biometric_signature.CreateSignatureConfig
import com.visionflutter.biometric_signature.DecryptConfig
import com.visionflutter.biometric_signature.DecryptResult
import com.visionflutter.biometric_signature.DecryptionAlgorithm
import com.visionflutter.biometric_signature.KeyCreationResult
import com.visionflutter.biometric_signature.KeyFormat
import com.visionflutter.biometric_signature.KeyType
import com.visionflutter.biometric_signature.PayloadFormat
import com.visionflutter.biometric_signature.SignatureFormat
import com.visionflutter.biometric_signature.SignatureResult
import io.flutter.embedding.android.ExclusiveAppComponent
import io.flutter.embedding.engine.FlutterEngine
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.MGF1ParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Cipher
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import org.bouncycastle.crypto.hpke.HPKE
import org.bouncycastle.crypto.util.PublicKeyFactory
import org.bouncycastle.pqc.crypto.xwing.XWingPublicKeyParameters
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Signing and decrypting with a key that needs no user authentication from an
 * engine with no activity attached, as a background engine is (for example one
 * handling a notification action while the app is closed). Also a prompting
 * call while the activity is stopped or destroyed, which must answer: the
 * plugin holds one lock for every key operation in the process across a prompt.
 */
@RunWith(AndroidJUnit4::class)
class BackgroundSigningTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val engines = mutableListOf<FlutterEngine>()

    @After
    fun tearDown() {
        engines.firstOrNull()?.let { engine ->
            await<Boolean> { done -> plugin(engine).deleteKeys(ALIAS) { done(it.getOrThrow()) } }
        }
        instrumentation.runOnMainSync { engines.forEach { it.destroy() } }
    }

    @Test
    fun signsWithAKeyThatNeedsNoAuthenticationFromAnEngineWithNoActivity() {
        val created = createKeyOnScreen(
            CreateKeysConfig(
                keyTypes = listOf(KeyType.ECDSA_P256),
                requireAuthentication = false,
            )
        )

        // A second engine, never attached to an activity, signs with it.
        val background = newEngine()
        val payload = "payload".toByteArray()
        val signed = await<SignatureResult> { done ->
            plugin(background).createSignatureFromBytes(
                payload,
                ALIAS,
                null,
                SignatureFormat.BASE64,
                KeyFormat.BASE64,
                null,
            ) { done(it.getOrThrow()) }
        }
        assertEquals(signed.error, BiometricError.SUCCESS, signed.code)
        val publicKey = KeyFactory.getInstance("EC")
            .generatePublic(X509EncodedKeySpec(created.publicKeyBytes!!))
        val verified = Signature.getInstance("SHA256withECDSA").run {
            initVerify(publicKey)
            update(payload)
            verify(signed.signatureBytes!!)
        }
        assertTrue("Signature does not verify against the created key", verified)
    }

    @Test
    fun decryptsWithAnRsaKeyThatNeedsNoAuthenticationFromAnEngineWithNoActivity() {
        val created = createKeyOnScreen(
            CreateKeysConfig(
                keyTypes = listOf(KeyType.RSA2048),
                requireAuthentication = false,
                decryptionAlgorithms = listOf(DecryptionAlgorithm.CLASSICAL),
            )
        )

        // Encrypted as the README tells servers to for Android RSA keys:
        // RSA-OAEP with SHA-256 and MGF1 SHA-1.
        val plaintext = "background secret"
        val publicKey = KeyFactory.getInstance("RSA")
            .generatePublic(X509EncodedKeySpec(created.publicKeyBytes!!))
        val ciphertext = Cipher.getInstance("RSA/ECB/OAEPPadding").run {
            init(
                Cipher.ENCRYPT_MODE,
                publicKey,
                OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT),
            )
            doFinal(plaintext.toByteArray())
        }

        // A second engine, never attached to an activity, decrypts it.
        val background = newEngine()
        val decrypted = await<DecryptResult> { done ->
            plugin(background).decrypt(
                Base64.encodeToString(ciphertext, Base64.NO_WRAP),
                ALIAS,
                PayloadFormat.BASE64,
                null,
                null,
            ) { done(it.getOrThrow()) }
        }
        assertEquals(decrypted.error, BiometricError.SUCCESS, decrypted.code)
        assertEquals(plaintext, decrypted.decryptedData)
    }

    /**
     * A sender that shares no code with the plugin, Bouncy Castle's HPKE,
     * seals to the X-Wing key as a server would: from the SubjectPublicKeyInfo
     * `createKeys` reported and nothing else. The plugin's native library
     * opens it, on an engine with no activity.
     */
    @Test
    fun opensWhatBouncyCastleSealsToAnXWingKeyFromAnEngineWithNoActivity() {
        val probe = newEngine()
        val supported = await<List<DecryptionAlgorithm>> { done ->
            plugin(probe).supportedDecryptionAlgorithms(null) { done(it.getOrThrow()) }
        }.contains(DecryptionAlgorithm.X_WING)
        assumeTrue("X-Wing decryption keys are not supported on this device", supported)

        val created = createKeyOnScreen(
            CreateKeysConfig(
                keyTypes = listOf(KeyType.ECDSA_P256),
                requireAuthentication = false,
                decryptionAlgorithms = listOf(DecryptionAlgorithm.X_WING),
            )
        )
        assertEquals(DecryptionAlgorithm.X_WING, created.decryptionAlgorithm)
        assertEquals(true, created.isHybridMode)

        // Bouncy Castle reads the key from the encoding the plugin reports.
        val recipient = PublicKeyFactory.createKey(
            Base64.decode(created.decryptingPublicKey!!, Base64.DEFAULT)
        )
        assertTrue("Not an X-Wing key to Bouncy Castle: $recipient", recipient is XWingPublicKeyParameters)

        // HPKE base mode with X-Wing, HKDF-SHA256 and AES-256-GCM; the payload
        // is the encapsulated key followed by the ciphertext.
        val info = "background/test".toByteArray()
        val plaintext = byteArrayOf(0x00, 0xff.toByte(), 0x58, 0x2d, 0x57, 0x69, 0x6e, 0x67)
        val sender = HPKE(HPKE.mode_base, HPKE.kem_X_WING, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256)
            .setupBaseS(recipient, info)
        val payload = sender.encapsulation + sender.seal(ByteArray(0), plaintext)
        assertEquals(1120 + plaintext.size + 16, payload.size)

        // A second engine, never attached to an activity, opens it.
        val background = newEngine()
        fun open(payload: ByteArray, info: ByteArray?): DecryptResult = await { done ->
            plugin(background).decryptBytes(payload, ALIAS, DecryptConfig(info = info), null) {
                done(it.getOrThrow())
            }
        }
        val opened = open(payload, info)
        assertEquals(opened.error, BiometricError.SUCCESS, opened.code)
        assertArrayEquals(plaintext, opened.decryptedBytes)

        // Bound to its info, and to every byte of the payload.
        assertEquals(BiometricError.INVALID_INPUT, open(payload, null).code)
        assertEquals(BiometricError.INVALID_INPUT, open(payload, "background/other".toByteArray()).code)
        for (index in listOf(0, 1100, 1120, payload.size - 1)) {
            val modified = payload.clone().also { it[index] = (it[index].toInt() xor 1).toByte() }
            val refused = open(modified, info)
            assertEquals("byte $index", BiometricError.INVALID_INPUT, refused.code)
            assertNull(refused.decryptedBytes)
        }
    }

    /**
     * androidx drops a prompt requested after the activity saved its state,
     * without calling back. The plugin refuses it instead, and the next key
     * operation, from any engine, still answers.
     */
    @Test
    fun aPromptRequestedWhileTheActivityIsStoppedAnswersNotInteractive() {
        assumeCredentialPrompts()
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val foreground = newEngine()
            scenario.onActivity { activity -> attach(foreground, activity) }
            createInteractiveKey(foreground)
            scenario.moveToState(Lifecycle.State.CREATED)

            val signed = signWithPrompt(foreground)
            assertEquals(signed.error, BiometricError.NOT_INTERACTIVE, signed.code)
            assertKeyLockIsFree()
            // Closing a stopped activity's scenario waits about 45 seconds.
            scenario.moveToState(Lifecycle.State.RESUMED)
        }
    }

    /**
     * A destroyed activity can't show a prompt or deliver its result. One
     * still attached, as an engine read before the lock was free can be, gets
     * the same answer.
     */
    @Test
    fun aPromptForADestroyedActivityAnswersNotInteractive() {
        assumeCredentialPrompts()
        val foreground = newEngine()
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity -> attach(foreground, activity) }
            createInteractiveKey(foreground)
        }

        val signed = signWithPrompt(foreground)
        assertEquals(signed.error, BiometricError.NOT_INTERACTIVE, signed.code)
        assertKeyLockIsFree()
    }

    /** A key that needs a credential prompt needs a screen lock to exist. */
    private fun assumeCredentialPrompts() {
        val keyguard = instrumentation.targetContext.getSystemService(KeyguardManager::class.java)
        assumeTrue("Needs a screen lock", keyguard.isDeviceSecure)
        assumeTrue("Needs device credentials in BiometricPrompt", Build.VERSION.SDK_INT >= Build.VERSION_CODES.R)
    }

    /** Creates a key under [ALIAS] that only a PIN, pattern or password unlocks. */
    private fun createInteractiveKey(engine: FlutterEngine) {
        val created = await<KeyCreationResult> { done ->
            plugin(engine).createKeys(
                ALIAS,
                CreateKeysConfig(keyTypes = listOf(KeyType.ECDSA_P256), useDeviceCredentials = true),
                KeyFormat.BASE64,
                null,
            ) { done(it.getOrThrow()) }
        }
        assertEquals(created.error, BiometricError.SUCCESS, created.code)
    }

    private fun signWithPrompt(engine: FlutterEngine): SignatureResult = await { done ->
        plugin(engine).createSignatureFromBytes(
            "payload".toByteArray(),
            ALIAS,
            CreateSignatureConfig(allowDeviceCredentials = true),
            SignatureFormat.BASE64,
            KeyFormat.BASE64,
            null,
        ) { done(it.getOrThrow()) }
    }

    /** A key operation from another engine answers, so no prompt holds the lock. */
    private fun assertKeyLockIsFree() {
        val other = newEngine()
        val aliases = await<List<String?>> { done ->
            plugin(other).listKeyAliases { done(it.getOrThrow()) }
        }
        assertTrue("$ALIAS missing from $aliases", aliases.contains(ALIAS))
    }

    /**
     * Creates a key under [ALIAS] on screen, with an activity attached, as an
     * app creates it, then detaches the activity again.
     */
    private fun createKeyOnScreen(config: CreateKeysConfig): KeyCreationResult =
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val foreground = newEngine()
            scenario.onActivity { activity -> attach(foreground, activity) }
            val created = await<KeyCreationResult> { done ->
                plugin(foreground).createKeys(ALIAS, config, KeyFormat.BASE64, null) {
                    done(it.getOrThrow())
                }
            }
            instrumentation.runOnMainSync { foreground.activityControlSurface.detachFromActivity() }
            assertNotNull(created.error, created.publicKeyBytes)
            created
        }

    /** A new engine, with the app's plugins registered and no Dart running. */
    private fun newEngine(): FlutterEngine {
        lateinit var engine: FlutterEngine
        instrumentation.runOnMainSync { engine = FlutterEngine(instrumentation.targetContext) }
        engines += engine
        return engine
    }

    private fun attach(engine: FlutterEngine, activity: MainActivity) {
        engine.activityControlSurface.attachToActivity(
            object : ExclusiveAppComponent<Activity> {
                override fun detachFromFlutterEngine() {}

                override fun getAppComponent(): Activity = activity
            },
            activity.lifecycle,
        )
    }

    private fun plugin(engine: FlutterEngine): BiometricSignaturePlugin =
        engine.plugins.get(BiometricSignaturePlugin::class.java) as BiometricSignaturePlugin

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
        check(latch.await(30, TimeUnit.SECONDS)) { "No answer within 30 seconds" }
        return answer.get()
    }

    private companion object {
        const val ALIAS = "background_signing_test"
    }
}

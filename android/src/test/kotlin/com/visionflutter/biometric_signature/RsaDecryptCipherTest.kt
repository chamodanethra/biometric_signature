package com.visionflutter.biometric_signature

import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import java.security.AlgorithmParameters
import java.security.InvalidAlgorithmParameterException
import java.security.InvalidKeyException
import java.security.Key
import java.security.PrivateKey
import java.security.Provider
import java.security.SecureRandom
import java.security.spec.AlgorithmParameterSpec
import javax.crypto.Cipher
import javax.crypto.CipherSpi
import javax.crypto.spec.OAEPParameterSpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class RsaDecryptCipherTest {
    private val dummyKey = object : PrivateKey {
        override fun getAlgorithm(): String = "RSA"
        override fun getFormat(): String = "PKCS#8"
        override fun getEncoded(): ByteArray? = null
    }

    @Suppress("DEPRECATION")
    private object TestProvider : Provider("TestProvider", 1.0, "Test")

    private class FakeCipher(
        transformation: String,
        private val onInit: (opmode: Int, key: Key, params: AlgorithmParameterSpec?) -> Unit
    ) : Cipher(
        object : CipherSpi() {
            override fun engineSetMode(mode: String?) {}
            override fun engineSetPadding(padding: String?) {}
            override fun engineGetBlockSize(): Int = 0
            override fun engineGetOutputSize(inputLen: Int): Int = 0
            override fun engineGetIV(): ByteArray? = null
            override fun engineGetParameters(): AlgorithmParameters? = null
            override fun engineInit(opmode: Int, key: Key?, random: SecureRandom?) {
                onInit(opmode, key!!, null)
            }

            override fun engineInit(
                opmode: Int,
                key: Key?,
                params: AlgorithmParameterSpec?,
                random: SecureRandom?
            ) {
                onInit(opmode, key!!, params)
            }

            override fun engineInit(
                opmode: Int,
                key: Key?,
                params: AlgorithmParameters?,
                random: SecureRandom?
            ) {
                onInit(opmode, key!!, null)
            }

            override fun engineUpdate(
                input: ByteArray?,
                inputOffset: Int,
                inputLen: Int
            ): ByteArray = ByteArray(0)

            override fun engineUpdate(
                input: ByteArray?,
                inputOffset: Int,
                inputLen: Int,
                output: ByteArray?,
                outputOffset: Int
            ): Int = 0

            override fun engineDoFinal(
                input: ByteArray?,
                inputOffset: Int,
                inputLen: Int
            ): ByteArray = ByteArray(0)

            override fun engineDoFinal(
                input: ByteArray?,
                inputOffset: Int,
                inputLen: Int,
                output: ByteArray?,
                outputOffset: Int
            ): Int = 0
        },
        TestProvider,
        transformation
    )

    @Test
    fun `KeyPermanentlyInvalidatedException during primary OAEP init is rethrown directly`() {
        val invalidated = KeyPermanentlyInvalidatedException("key invalidated")
        val attempted = mutableListOf<String>()

        val thrown = assertThrows(KeyPermanentlyInvalidatedException::class.java) {
            openRsaDecryptCipher(
                dummyKey,
                encryptionPaddings = arrayOf(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP),
                cipherFactory = { transformation ->
                    attempted += transformation
                    FakeCipher(transformation) { _, _, _ -> throw invalidated }
                }
            )
        }

        assertSame(invalidated, thrown)
        assertEquals(listOf(Constants.RSA_OAEP_TRANSFORMATION), attempted)
    }

    @Test
    fun `KeyPermanentlyInvalidatedException during fallback OAEP init is rethrown directly`() {
        val invalidated = KeyPermanentlyInvalidatedException("key invalidated")
        val attempted = mutableListOf<String>()

        val thrown = assertThrows(KeyPermanentlyInvalidatedException::class.java) {
            openRsaDecryptCipher(
                dummyKey,
                encryptionPaddings = arrayOf(
                    KeyProperties.ENCRYPTION_PADDING_RSA_OAEP,
                    KeyProperties.ENCRYPTION_PADDING_RSA_PKCS1
                ),
                cipherFactory = { transformation ->
                    attempted += transformation
                    FakeCipher(transformation) { _, _, _ ->
                        when (transformation) {
                            Constants.RSA_OAEP_TRANSFORMATION ->
                                throw InvalidAlgorithmParameterException("explicit spec unsupported")
                            Constants.RSA_OAEP_SHA256_TRANSFORMATION -> throw invalidated
                            else -> error("unexpected transformation $transformation")
                        }
                    }
                }
            )
        }

        assertSame(invalidated, thrown)
        assertEquals(
            listOf(Constants.RSA_OAEP_TRANSFORMATION, Constants.RSA_OAEP_SHA256_TRANSFORMATION),
            attempted
        )
    }

    @Test
    fun `UserNotAuthenticatedException during OAEP init is rethrown directly`() {
        val authRequired = UserNotAuthenticatedException("auth required")
        val attempted = mutableListOf<String>()

        val thrown = assertThrows(UserNotAuthenticatedException::class.java) {
            openRsaDecryptCipher(
                dummyKey,
                encryptionPaddings = arrayOf(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP),
                cipherFactory = { transformation ->
                    attempted += transformation
                    FakeCipher(transformation) { _, _, _ -> throw authRequired }
                }
            )
        }

        assertSame(authRequired, thrown)
        assertEquals(listOf(Constants.RSA_OAEP_TRANSFORMATION), attempted)
    }

    @Test
    fun `UserNotAuthenticatedException during fallback OAEP init is rethrown directly`() {
        val authRequired = UserNotAuthenticatedException("auth required")
        val attempted = mutableListOf<String>()

        val thrown = assertThrows(UserNotAuthenticatedException::class.java) {
            openRsaDecryptCipher(
                dummyKey,
                encryptionPaddings = arrayOf(
                    KeyProperties.ENCRYPTION_PADDING_RSA_OAEP,
                    KeyProperties.ENCRYPTION_PADDING_RSA_PKCS1
                ),
                cipherFactory = { transformation ->
                    attempted += transformation
                    FakeCipher(transformation) { _, _, _ ->
                        when (transformation) {
                            Constants.RSA_OAEP_TRANSFORMATION ->
                                throw InvalidAlgorithmParameterException("explicit spec unsupported")
                            Constants.RSA_OAEP_SHA256_TRANSFORMATION -> throw authRequired
                            else -> error("unexpected transformation $transformation")
                        }
                    }
                }
            )
        }

        assertSame(authRequired, thrown)
        assertEquals(
            listOf(Constants.RSA_OAEP_TRANSFORMATION, Constants.RSA_OAEP_SHA256_TRANSFORMATION),
            attempted
        )
    }

    @Test
    fun `OAEP-only key never attempts PKCS1 padding when OAEP fails`() {
        val oaepFailure = InvalidKeyException("oaep rejected")
        val attempted = mutableListOf<String>()

        val thrown = assertThrows(InvalidKeyException::class.java) {
            openRsaDecryptCipher(
                dummyKey,
                encryptionPaddings = arrayOf(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP),
                cipherFactory = { transformation ->
                    attempted += transformation
                    FakeCipher(transformation) { _, _, _ -> throw oaepFailure }
                }
            )
        }

        assertSame(oaepFailure, thrown)
        assertEquals(
            listOf(Constants.RSA_OAEP_TRANSFORMATION, Constants.RSA_OAEP_SHA256_TRANSFORMATION),
            attempted
        )
    }

    @Test
    fun `unreadable KeyInfo fails closed and never attempts PKCS1 padding`() {
        val oaepFailure = InvalidKeyException("oaep rejected")
        val attempted = mutableListOf<String>()

        val thrown = assertThrows(InvalidKeyException::class.java) {
            openRsaDecryptCipher(
                dummyKey,
                encryptionPaddings = null,
                cipherFactory = { transformation ->
                    attempted += transformation
                    FakeCipher(transformation) { _, _, _ -> throw oaepFailure }
                }
            )
        }

        assertSame(oaepFailure, thrown)
        assertEquals(
            listOf(Constants.RSA_OAEP_TRANSFORMATION, Constants.RSA_OAEP_SHA256_TRANSFORMATION),
            attempted
        )
    }

    @Test
    fun `default KeyInfo lookup fails closed on JVM without AndroidKeyStore`() {
        val oaepFailure = InvalidKeyException("oaep rejected")
        val attempted = mutableListOf<String>()

        val thrown = assertThrows(InvalidKeyException::class.java) {
            openRsaDecryptCipher(
                dummyKey,
                cipherFactory = { transformation ->
                    attempted += transformation
                    FakeCipher(transformation) { _, _, _ -> throw oaepFailure }
                }
            )
        }

        assertSame(oaepFailure, thrown)
        assertEquals(
            listOf(Constants.RSA_OAEP_TRANSFORMATION, Constants.RSA_OAEP_SHA256_TRANSFORMATION),
            attempted
        )
    }

    @Test
    fun `legacy PKCS1-only key opens PKCS1 transformation directly`() {
        val attempted = mutableListOf<String>()
        var opened: Cipher? = null

        val cipher = openRsaDecryptCipher(
            dummyKey,
            encryptionPaddings = arrayOf(KeyProperties.ENCRYPTION_PADDING_RSA_PKCS1),
            cipherFactory = { transformation ->
                attempted += transformation
                FakeCipher(transformation) { opmode, key, params ->
                    assertEquals(Cipher.DECRYPT_MODE, opmode)
                    assertSame(dummyKey, key)
                    assertEquals(null, params)
                }.also { opened = it }
            }
        )

        assertSame(opened, cipher)
        assertEquals(listOf(Constants.RSA_PKCS1_TRANSFORMATION), attempted)
    }

    @Test
    fun `allowLegacyPkcs1 false rejects legacy PKCS1-only key without attempting PKCS1`() {
        val attempted = mutableListOf<String>()

        val thrown = assertThrows(InvalidKeyException::class.java) {
            openRsaDecryptCipher(
                dummyKey,
                encryptionPaddings = arrayOf(KeyProperties.ENCRYPTION_PADDING_RSA_PKCS1),
                cipherFactory = { transformation ->
                    attempted += transformation
                    FakeCipher(transformation) { _, _, _ -> }
                },
                allowLegacyPkcs1 = false
            )
        }

        assertEquals("RSA key does not authorize OAEP decryption", thrown.message)
        assertEquals(emptyList<String>(), attempted)
    }

    @Test
    fun `allowLegacyPkcs1 false never falls back to PKCS1 on dual-padding key`() {
        val oaepFailure = InvalidKeyException("oaep rejected")
        val attempted = mutableListOf<String>()

        val thrown = assertThrows(InvalidKeyException::class.java) {
            openRsaDecryptCipher(
                dummyKey,
                encryptionPaddings = arrayOf(
                    KeyProperties.ENCRYPTION_PADDING_RSA_OAEP,
                    KeyProperties.ENCRYPTION_PADDING_RSA_PKCS1
                ),
                cipherFactory = { transformation ->
                    attempted += transformation
                    FakeCipher(transformation) { _, _, _ -> throw oaepFailure }
                },
                allowLegacyPkcs1 = false
            )
        }

        assertSame(oaepFailure, thrown)
        assertEquals(
            listOf(Constants.RSA_OAEP_TRANSFORMATION, Constants.RSA_OAEP_SHA256_TRANSFORMATION),
            attempted
        )
    }

    @Test
    fun `primary OAEP InvalidAlgorithmParameterException falls back to SHA256 OAEP without PKCS1`() {
        val attempted = mutableListOf<String>()
        var primarySpec: AlgorithmParameterSpec? = null
        var opened: Cipher? = null

        val cipher = openRsaDecryptCipher(
            dummyKey,
            encryptionPaddings = arrayOf(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP),
            cipherFactory = { transformation ->
                attempted += transformation
                FakeCipher(transformation) { opmode, key, params ->
                    assertEquals(Cipher.DECRYPT_MODE, opmode)
                    assertSame(dummyKey, key)
                    if (transformation == Constants.RSA_OAEP_TRANSFORMATION) {
                        primarySpec = params
                        throw InvalidAlgorithmParameterException("MGF1 spec unsupported")
                    }
                }.also { opened = it }
            }
        )

        assertSame(opened, cipher)
        assertTrue(primarySpec is OAEPParameterSpec)
        assertSame(Constants.RSA_OAEP_SHA256_MGF1_SHA1, primarySpec)
        assertEquals(
            listOf(Constants.RSA_OAEP_TRANSFORMATION, Constants.RSA_OAEP_SHA256_TRANSFORMATION),
            attempted
        )
    }

    @Test
    fun `key with no encryption paddings fails closed with InvalidKeyException`() {
        val attempted = mutableListOf<String>()

        val thrown = assertThrows(InvalidKeyException::class.java) {
            openRsaDecryptCipher(
                dummyKey,
                encryptionPaddings = emptyArray(),
                cipherFactory = { transformation ->
                    attempted += transformation
                    FakeCipher(transformation) { _, _, _ -> }
                }
            )
        }

        assertEquals("RSA key does not authorize OAEP decryption", thrown.message)
        assertEquals(emptyList<String>(), attempted)
    }
}

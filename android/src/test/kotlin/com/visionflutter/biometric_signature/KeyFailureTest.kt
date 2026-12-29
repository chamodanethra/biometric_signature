package com.visionflutter.biometric_signature

import android.security.KeyStoreException
import java.io.IOException
import java.security.InvalidKeyException
import java.security.ProviderException
import java.security.SignatureException
import java.security.UnrecoverableKeyException
import javax.crypto.AEADBadTagException
import javax.crypto.BadPaddingException
import javax.crypto.IllegalBlockSizeException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class KeyFailureTest {
    @Test
    fun `only permanent missing or corrupt key errors prove key loss`() {
        for (code in listOf(KeyStoreException.ERROR_KEY_CORRUPTED, KeyStoreException.ERROR_KEY_DOES_NOT_EXIST)) {
            assertTrue(isPermanentKeystoreError(code, transient = false))
            assertFalse(isPermanentKeystoreError(code, transient = true))
        }
        for (code in listOf(
            KeyStoreException.ERROR_USER_AUTHENTICATION_REQUIRED,
            KeyStoreException.ERROR_KEYSTORE_UNINITIALIZED,
            KeyStoreException.ERROR_KEY_OPERATION_EXPIRED,
            KeyStoreException.ERROR_INTERNAL_SYSTEM_ERROR,
            KeyStoreException.ERROR_OTHER
        )) {
            assertFalse(isPermanentKeystoreError(code, transient = false))
            assertFalse(isPermanentKeystoreError(code, transient = true))
        }
    }

    @Test
    fun `a rejected stored key differs from a provider or storage outage`() {
        val unusable = UnrecoverableKeyException()
        assertTrue(isPermanentKeyFailure(unusable))
        assertTrue(isPermanentKeyFailure(InvalidKeyException()))
        assertTrue(isPermanentKeyFailure(InvalidKeyException(Exception("opaque platform cause"))))
        assertEquals(BiometricError.KEY_INVALIDATED, ErrorMapper.mapToBiometricError(unusable))
        val busy = UnrecoverableKeyException().apply { initCause(IOException()) }
        assertFalse(isPermanentKeyFailure(busy))
        assertFalse(isPermanentKeyFailure(InvalidKeyException(ProviderException())))
        assertFalse(isPermanentKeyFailure(XWingAccessException(IOException())))
        assertEquals(BiometricError.UNKNOWN, ErrorMapper.mapToBiometricError(busy))
        // An invalid caller-supplied key is not evidence of key loss.
        assertEquals(BiometricError.UNKNOWN, ErrorMapper.mapToBiometricError(InvalidKeyException()))
    }

    @Test
    fun `a locked device is not evidence of a broken key`() {
        // What Android 9 to 12L throws for a key with unlockedDeviceRequired
        // while the device is locked. Android 13+ has a typed error for it.
        val locked = InvalidKeyException("Keystore operation failed", Exception("Device locked"))
        assertFalse(isPermanentKeyFailure(locked))
        assertFalse(isPermanentKeyFailure(SignatureException(locked)))
        assertEquals(BiometricError.AUTHENTICATION_FAILED, ErrorMapper.mapToBiometricError(locked))
        // Any other code in the same wrapper still means the key was rejected.
        assertTrue(isPermanentKeyFailure(InvalidKeyException("Keystore operation failed", Exception("Invalid key blob"))))
    }

    @Test
    fun `only key loss and missing authentication override an operation error`() {
        // Only the X-Wing store reports an outage, even when it is wrapped.
        assertEquals(BiometricError.NOT_AVAILABLE, ErrorMapper.mapToBiometricError(XWingAccessException(IOException())))
        assertEquals(
            BiometricError.NOT_AVAILABLE,
            ErrorMapper.mapToBiometricError(IllegalStateException(XWingAccessException(IOException())))
        )
        assertEquals(BiometricError.UNKNOWN, ErrorMapper.mapToBiometricError(java.security.KeyStoreException()))
        // A ciphertext the Keystore rejected. KeyTypesTest covers the
        // KeyStoreException that Android 13+ attaches to these on a device.
        assertEquals(BiometricError.UNKNOWN, ErrorMapper.mapToBiometricError(BadPaddingException()))
        assertEquals(BiometricError.UNKNOWN, ErrorMapper.mapToBiometricError(AEADBadTagException()))
    }

    @Test
    fun `padding and block size errors return generic Decryption failed message without provider details`() {
        val badPadding = BadPaddingException("OAEP decoding error")
        assertEquals(BiometricError.UNKNOWN, ErrorMapper.mapToBiometricError(badPadding))
        assertEquals("Decryption failed", ErrorMapper.safeErrorMessage(badPadding))

        val aeadBadTag = AEADBadTagException("mac check failed")
        assertEquals(BiometricError.UNKNOWN, ErrorMapper.mapToBiometricError(aeadBadTag))
        assertEquals("Decryption failed", ErrorMapper.safeErrorMessage(aeadBadTag))

        val illegalBlockSize = IllegalBlockSizeException("Data must not be longer than 256 bytes")
        assertEquals(BiometricError.UNKNOWN, ErrorMapper.mapToBiometricError(illegalBlockSize))
        assertEquals("Decryption failed", ErrorMapper.safeErrorMessage(illegalBlockSize))

        val wrapped = RuntimeException("outer context", BadPaddingException("secret detail"))
        assertEquals(BiometricError.UNKNOWN, ErrorMapper.mapToBiometricError(wrapped))
        assertEquals("Decryption failed", ErrorMapper.safeErrorMessage(wrapped))

        val otherUnknown = IllegalStateException(
            "/data/user/0/com.example/files/biometric_ec_wrapped_secret.bin [src=prompt cred=false]",
            RuntimeException("99")
        )
        assertEquals(BiometricError.UNKNOWN, ErrorMapper.mapToBiometricError(otherUnknown))
        assertEquals(
            "Biometric operation failed (code=99)",
            ErrorMapper.safeErrorMessage(otherUnknown)
        )

        val noCodeUnknown = IllegalStateException("Failed to atomically write biometric_ec_wrapped_alice.bin")
        assertEquals(BiometricError.UNKNOWN, ErrorMapper.mapToBiometricError(noCodeUnknown))
        assertEquals("Biometric operation failed", ErrorMapper.safeErrorMessage(noCodeUnknown))
    }
}

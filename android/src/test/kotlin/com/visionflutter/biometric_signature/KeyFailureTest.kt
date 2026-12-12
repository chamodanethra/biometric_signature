package com.visionflutter.biometric_signature

import android.security.KeyStoreException
import java.io.IOException
import java.security.InvalidKeyException
import java.security.ProviderException
import java.security.UnrecoverableKeyException
import javax.crypto.AEADBadTagException
import javax.crypto.BadPaddingException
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
}

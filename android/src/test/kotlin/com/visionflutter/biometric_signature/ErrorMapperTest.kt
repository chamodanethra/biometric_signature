package com.visionflutter.biometric_signature

import androidx.biometric.BiometricManager
import org.junit.Assert.assertEquals
import org.junit.Test

class ErrorMapperTest {
    private fun map(code: Int, button: NegativeButton) =
        ErrorMapper.mapToBiometricError(PromptException(button.text, code, button))

    @Test
    fun backStillCancelsWhenFallbackIsOffered() {
        assertEquals(BiometricError.USER_CANCELED, map(10, NegativeButton(null, "Other", false)))
    }

    @Test
    fun defaultAndCustomCancelButtonsStillCancel() {
        val default = NegativeButton(null, null, false)
        assertEquals("Cancel", default.text)
        assertEquals(BiometricError.USER_CANCELED, map(13, default))
        assertEquals(BiometricError.USER_CANCELED, map(13, NegativeButton("Other", null, false)))
    }

    @Test
    fun fallbackDependsOnSelectedOptionEvenWhenLabelsMatch() {
        val button = NegativeButton("Cancel", "Cancel", false)
        assertEquals(BiometricError.USER_FALLBACK, map(13, button))
        assertEquals("Other", NegativeButton("Close", "Other", false).text)
    }

    @Test
    fun blankOrIgnoredFallbackKeepsCancelAction() {
        for (button in listOf(NegativeButton("Close", " ", false), NegativeButton("Close", "Other", true))) {
            assertEquals("Close", button.text)
            assertEquals(BiometricError.USER_CANCELED, map(13, button))
        }
    }

    @Test
    fun systemCancellationIsDistinctFromNoSpace() {
        val button = NegativeButton(null, "Other", false)
        assertEquals(BiometricError.SYSTEM_CANCELED, map(5, button))
        assertEquals(BiometricError.UNKNOWN, map(4, button))
    }

    @Test
    fun blankCancelLabelUsesDefault() {
        for (label in listOf("", "  ")) {
            val button = NegativeButton(label, null, false)
            assertEquals("Cancel", button.text)
            assertEquals(BiometricError.USER_CANCELED, map(13, button))
        }
    }

    // The same condition the check before the prompt reports as
    // BIOMETRIC_ERROR_HW_UNAVAILABLE.
    @Test
    fun sensorThatFailsWhileThePromptIsOpenIsNotAvailable() {
        val error = PromptException("Hardware not available", 1, NegativeButton(null, null, false))
        assertEquals(BiometricError.NOT_AVAILABLE, ErrorMapper.mapToBiometricError(error))
        assertEquals("Biometric authentication is not available", ErrorMapper.safeErrorMessage(error))
    }

    // Why createKeys refuses a key that needs authentication before it deletes
    // the old one: no screen lock, or no biometrics for a biometric-only key.
    @Test
    fun aKeyNobodyCouldUnlockIsRefusedWithTheReason() {
        assertEquals(BiometricError.PASSCODE_NOT_SET, ErrorMapper.mapToBiometricError(NoScreenLockException()))
        assertEquals(
            "No screen lock configured. Set up a PIN, pattern, or password to use biometrics",
            ErrorMapper.safeErrorMessage(NoScreenLockException())
        )
        for ((status, expected) in listOf(
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED to BiometricError.NOT_ENROLLED,
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE to BiometricError.NOT_AVAILABLE,
        )) {
            val error = SecurityException("Biometric not available (code: ${ErrorMapper.biometricErrorName(status)})")
            assertEquals(expected, ErrorMapper.mapToBiometricError(error))
        }
    }

    @Test
    fun blankPromptMessageUsesDefault() {
        for (message in listOf(null, "", " \n")) {
            assertEquals("Authenticate", promptTitle(message))
            assertEquals("Create a key", promptTitle(message, default = "Create a key"))
        }
        assertEquals("Approve", promptTitle("Approve", default = "Create a key"))
    }
}

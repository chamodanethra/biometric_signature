package com.visionflutter.biometric_signature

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

    @Test
    fun blankPromptMessageUsesDefault() {
        for (message in listOf(null, "", " \n")) {
            assertEquals("Authenticate", promptTitle(message))
            assertEquals("Create a key", promptTitle(message, default = "Create a key"))
        }
        assertEquals("Approve", promptTitle("Approve", default = "Create a key"))
    }
}

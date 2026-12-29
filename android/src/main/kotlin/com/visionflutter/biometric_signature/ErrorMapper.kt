package com.visionflutter.biometric_signature

import android.os.Build
import android.security.KeyStoreException
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.UserNotAuthenticatedException
import androidx.annotation.RequiresApi
import androidx.biometric.BiometricManager
import java.io.IOException
import java.security.InvalidKeyException
import java.security.ProviderException
import java.security.UnrecoverableKeyException
import javax.crypto.BadPaddingException
import javax.crypto.IllegalBlockSizeException
import kotlinx.coroutines.CancellationException

@RequiresApi(Build.VERSION_CODES.TIRAMISU)
internal fun isPermanentKeystoreError(code: Int, transient: Boolean): Boolean =
    !transient && (code == KeyStoreException.ERROR_KEY_CORRUPTED ||
        code == KeyStoreException.ERROR_KEY_DOES_NOT_EXIST)

// How Android 9 to 12L words KeyMint's DEVICE_LOCKED. The exception that
// carries the code itself is hidden from apps before API 33.
private const val DEVICE_LOCKED_MESSAGE = "Device locked"

private fun Throwable.causeChain(): List<Throwable> = generateSequence(this) { it.cause }.take(10).toList()

// Android often wraps the useful error in a JCA exception. A typed provider
// error takes precedence over the generic wrapper. Before API 33 providers
// may expose only an unrecoverable entry or an invalid key at initialization.
// Its notAvailable answers describe key lookups; an operation can fail for
// other reasons, so mapToBiometricError uses only the definite answers.
private fun keyFailureCode(error: Throwable, storedKey: Boolean): BiometricError? {
    val causes = error.causeChain()
    if (causes.any { it is XWingAccessException }) return BiometricError.NOT_AVAILABLE
    if (causes.any { it is KeyPermanentlyInvalidatedException }) return BiometricError.KEY_INVALIDATED
    if (causes.any { it is UserNotAuthenticatedException }) return BiometricError.AUTHENTICATION_FAILED
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        val failure = causes.filterIsInstance<KeyStoreException>().firstOrNull()
        if (failure != null) return when {
            isPermanentKeystoreError(failure.numericErrorCode, failure.isTransientFailure) ->
                BiometricError.KEY_INVALIDATED
            failure.requiresUserAuthentication() -> BiometricError.AUTHENTICATION_FAILED
            else -> BiometricError.NOT_AVAILABLE
        }
    }
    // A key created with unlockedDeviceRequired is intact and works again once
    // the device is unlocked. API 33+ gives the same answer above.
    if (causes.any { it.message == DEVICE_LOCKED_MESSAGE }) return BiometricError.AUTHENTICATION_FAILED
    // Don't infer damage from an I/O outage, a provider failure, a subclass
    // such as KeyNotYetValidException, or an invalid caller-supplied key.
    if (causes.any { it is java.security.KeyStoreException }) return BiometricError.NOT_AVAILABLE
    val rejected = causes.any {
        it is UnrecoverableKeyException || (storedKey && it.javaClass == InvalidKeyException::class.java)
    }
    if (!rejected) return null
    if (causes.any { it is IOException || it is ProviderException }) return BiometricError.NOT_AVAILABLE
    return BiometricError.KEY_INVALIDATED
}

internal fun isPermanentKeyFailure(error: Throwable): Boolean =
    keyFailureCode(error, storedKey = true) == BiometricError.KEY_INVALIDATED

/**
 * Thrown when the key material an operation needs is missing for the alias: the
 * keystore signing key, or a hybrid-mode decryption key. Mapped to
 * [BiometricError.KEY_NOT_FOUND] so callers can tell "no key" apart from an
 * unexpected failure.
 */
class KeyNotFoundException(message: String) : IllegalStateException(message)

/**
 * Thrown when a BiometricPrompt can't be shown, or can't deliver its result,
 * because its activity is in the background or gone. Mapped to
 * [BiometricError.NOT_INTERACTIVE]: the same call works once the app is in
 * the foreground again.
 */
class PromptNotInteractiveException :
    SecurityException("The app is not in the foreground [src=lifecycle]")

/**
 * Thrown when a key that needs authentication can't be created because the
 * device has no PIN, pattern or password. Mapped to
 * [BiometricError.PASSCODE_NOT_SET].
 */
class NoScreenLockException :
    SecurityException("The device has no screen lock [src=availability]")

object ErrorMapper {
    fun safeErrorMessage(e: Throwable): String {
        return when (val code = mapToBiometricError(e)) {
            BiometricError.USER_CANCELED -> "Authentication was canceled"
            BiometricError.USER_FALLBACK -> "Fallback button pressed"
            BiometricError.SYSTEM_CANCELED -> "Authentication was canceled by the system"
            BiometricError.NOT_AVAILABLE -> "Biometric authentication is not available"
            BiometricError.NOT_ENROLLED -> "No biometrics enrolled on this device"
            BiometricError.LOCKED_OUT -> "Too many attempts. Try again later"
            BiometricError.LOCKED_OUT_PERMANENT -> "Biometric authentication is permanently locked. Use device credentials to unlock"
            BiometricError.KEY_NOT_FOUND -> "Biometric key not found"
            BiometricError.KEY_INVALIDATED -> "Biometric key has been invalidated"
            BiometricError.SECURITY_UPDATE_REQUIRED -> "A security update is required"
            BiometricError.NOT_SUPPORTED -> if (e is KeyPolicyUnsupportedException) {
                e.message ?: "Operation not supported on this device"
            } else {
                "Operation not supported on this device"
            }
            BiometricError.INVALID_INPUT -> "Invalid input provided"
            BiometricError.PROMPT_ERROR -> "Biometric prompt error"
            BiometricError.KEY_ALREADY_EXISTS -> "Key already exists"
            BiometricError.PASSCODE_NOT_SET -> "No screen lock configured. Set up a PIN, pattern, or password to use biometrics"
            BiometricError.AUTHENTICATION_FAILED -> "Authentication failed, please try again"
            BiometricError.NOT_INTERACTIVE -> "Biometric prompt could not be shown right now"
            else -> {
                if (e.causeChain().any { it is BadPaddingException || it is IllegalBlockSizeException }) {
                    return "Decryption failed"
                }
                // Preserve only the numeric error code for UNKNOWN failures so
                // internal paths, aliases, provider details, and [src=...] tags
                // are never leaked to callers.
                val causeCode = e.cause?.message?.toIntOrNull()
                if (causeCode != null) "Biometric operation failed (code=$causeCode)"
                else "Biometric operation failed"
            }
        }
    }

    fun mapToBiometricError(e: Throwable): BiometricError {
        val msg = e.message ?: ""
        val causeCode = e.cause?.message?.toIntOrNull()

        // Only a definite answer about the key overrides the mapping below.
        // Android also wraps a rejected operation, such as a ciphertext with
        // bad padding or a bad tag, in a KeyStoreException: no sign of an outage.
        keyFailureCode(e, storedKey = false)
            ?.takeIf { it == BiometricError.KEY_INVALIDATED || it == BiometricError.AUTHENTICATION_FAILED }
            ?.let { return it }
        return when {
            e is KeyPolicyUnsupportedException -> BiometricError.NOT_SUPPORTED
            e is InvalidXWingKey -> BiometricError.KEY_INVALIDATED
            e.causeChain().any { it is XWingAccessException } -> BiometricError.NOT_AVAILABLE
            e is XWingUnavailableException -> BiometricError.NOT_SUPPORTED
            e is PromptNotInteractiveException -> BiometricError.NOT_INTERACTIVE
            e is NoScreenLockException -> BiometricError.PASSCODE_NOT_SET
            msg.contains("BIOMETRIC_ERROR_NONE_ENROLLED") -> BiometricError.NOT_ENROLLED
            msg.contains("BIOMETRIC_ERROR_NO_HARDWARE") -> BiometricError.NOT_AVAILABLE
            msg.contains("BIOMETRIC_ERROR_HW_UNAVAILABLE") -> BiometricError.NOT_AVAILABLE
            msg.contains("BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED") -> BiometricError.SECURITY_UPDATE_REQUIRED
            msg.contains("BIOMETRIC_ERROR_UNSUPPORTED") -> BiometricError.NOT_SUPPORTED

            causeCode == 1 -> BiometricError.NOT_AVAILABLE
            causeCode == 2 -> BiometricError.AUTHENTICATION_FAILED
            causeCode == 5 -> BiometricError.SYSTEM_CANCELED
            causeCode == 7 -> BiometricError.LOCKED_OUT
            causeCode == 9 -> BiometricError.LOCKED_OUT_PERMANENT
            causeCode == 10 -> BiometricError.USER_CANCELED
            causeCode == 11 -> BiometricError.NOT_ENROLLED
            causeCode == 12 -> BiometricError.NOT_AVAILABLE
            causeCode == 13 -> if (e is PromptException && e.button.isFallback) {
                BiometricError.USER_FALLBACK
            } else {
                BiometricError.USER_CANCELED
            }
            causeCode == 14 -> BiometricError.PASSCODE_NOT_SET
            causeCode == 15 -> BiometricError.SECURITY_UPDATE_REQUIRED

            e is KeyNotFoundException -> BiometricError.KEY_NOT_FOUND

            e is CancellationException -> BiometricError.USER_CANCELED

            // The key required auth that wasn't satisfied — a failed attempt.
            msg.contains("Key user not authenticated") -> BiometricError.AUTHENTICATION_FAILED

            e is IllegalArgumentException && (msg.contains("Base64") || msg.contains("payload")) -> BiometricError.INVALID_INPUT

            else -> BiometricError.UNKNOWN
        }
    }

    /// True if [e] (or any throwable in its cause chain) is an Android Keystore
    /// operation that was pruned: `INVALID_OPERATION_HANDLE` / "Call on finalized
    /// operation with outcome: Pruned". This is transient — the key is intact, but
    /// the in-flight operation slot was reclaimed (typically while the app sat in
    /// the background behind a device-credential prompt), so re-running
    /// begin() + auth() + finish() usually succeeds.
    fun isPrunedOperationError(e: Throwable): Boolean {
        var current: Throwable? = e
        while (current != null) {
            val msg = current.message ?: ""
            if (msg.contains("INVALID_OPERATION_HANDLE") ||
                msg.contains("Invalid operation handle") ||
                msg.contains("outcome: Pruned")
            ) {
                return true
            }
            current = current.cause
        }
        return false
    }

    fun biometricErrorName(code: Int) = when (code) {
        BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> "BIOMETRIC_ERROR_NO_HARDWARE"
        BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> "BIOMETRIC_ERROR_HW_UNAVAILABLE"
        BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> "BIOMETRIC_ERROR_NONE_ENROLLED"
        BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED -> "BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED"
        BiometricManager.BIOMETRIC_ERROR_UNSUPPORTED -> "BIOMETRIC_ERROR_UNSUPPORTED"
        BiometricManager.BIOMETRIC_STATUS_UNKNOWN -> "BIOMETRIC_STATUS_UNKNOWN"
        else -> "UNKNOWN_ERROR"
    }

    fun mapBiometricManagerError(
        canAuthResult: Int,
        requestedStrength: BiometricStrength
    ): Pair<BiometricError, String> {
        return when (canAuthResult) {
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> Pair(
                BiometricError.NOT_AVAILABLE,
                "No biometric hardware available"
            )

            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> Pair(
                BiometricError.NOT_AVAILABLE,
                "Biometric hardware unavailable"
            )

            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> {
                val strengthName =
                    if (requestedStrength == BiometricStrength.STRONG) "Class 3 (strong)" else "Class 2+ (weak or strong)"
                Pair(BiometricError.NOT_ENROLLED, "No $strengthName biometrics enrolled.")
            }

            BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED -> Pair(
                BiometricError.SECURITY_UPDATE_REQUIRED,
                "Security update required"
            )

            BiometricManager.BIOMETRIC_ERROR_UNSUPPORTED -> Pair(
                BiometricError.NOT_SUPPORTED,
                "Biometric authentication not supported"
            )

            BiometricManager.BIOMETRIC_STATUS_UNKNOWN -> Pair(BiometricError.UNKNOWN, "Biometric status unknown")
            else -> Pair(BiometricError.UNKNOWN, "Unknown biometric error (code: $canAuthResult)")
        }
    }
}

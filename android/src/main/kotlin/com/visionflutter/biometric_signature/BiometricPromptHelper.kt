package com.visionflutter.biometric_signature

import android.content.Context
import android.content.pm.PackageManager
import android.content.res.Resources
import android.os.Build
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/// Result of a biometric authentication attempt.
///
/// Currently only [Success] is produced — failures are surfaced via thrown
/// exceptions. Modelled as a sealed interface to keep the contract open for
/// future variants (e.g. canceled, retry-needed) without breaking callers.
sealed interface AuthenticationOutcome {
    data class Success(
        val cryptoObject: BiometricPrompt.CryptoObject?,
        val authenticationType: AuthenticationType
    ) : AuthenticationOutcome
}

/**
 * The title a prompt shows. A blank [message] counts as missing: `PromptInfo`
 * refuses to build with an empty title.
 */
internal fun promptTitle(message: String?, default: String = "Authenticate"): String =
    message?.takeIf { it.isNotBlank() } ?: default

internal class NegativeButton(cancel: String?, fallback: String?, allowDeviceCredentials: Boolean) {
    private val fallbackLabel = fallback?.takeIf { !allowDeviceCredentials && it.isNotBlank() }
    val text = fallbackLabel ?: cancel?.takeIf { it.isNotBlank() } ?: "Cancel"
    val isFallback = fallbackLabel != null
}

internal class PromptException(message: String, code: Int, val button: NegativeButton) :
    SecurityException(message, Throwable(code.toString()))

class BiometricPromptHelper(private val appContext: Context) {

    /** Android advertises hardware even when it cannot be used by an app. */
    fun detectBiometricHardware(): List<BiometricType> = buildList {
        val pm = appContext.packageManager
        if (pm.hasSystemFeature(PackageManager.FEATURE_FACE)) add(BiometricType.FACE)
        if (pm.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT)) add(BiometricType.FINGERPRINT)
        if (pm.hasSystemFeature(PackageManager.FEATURE_IRIS)) add(BiometricType.IRIS)
    }

    /**
     * After canAuthenticate succeeds, use the prompt labels to estimate which
     * of the reported sensors meet [authenticators]. Android may omit types
     * from these labels, so fall back to the hardware list if none match.
     */
    fun detectBiometricTypes(
        biometricManager: BiometricManager,
        authenticators: Int,
        hardware: List<BiometricType>
    ): List<BiometricType> {
        if (hardware.size < 2) return hardware

        var buttonLabel: String? = null
        try {
            val getStringsMethod = BiometricManager::class.java.getMethod(
                "getStrings", Int::class.javaPrimitiveType
            )
            val strings = getStringsMethod.invoke(biometricManager, authenticators)
            if (strings != null) {
                val getButtonLabel = strings.javaClass.getMethod("getButtonLabel")
                val getPromptMessage = try {
                    strings.javaClass.getMethod("getPromptMessage")
                } catch (_: Exception) {
                    null
                }

                buttonLabel = listOfNotNull(
                    (getButtonLabel.invoke(strings) as? CharSequence)?.toString(),
                    (getPromptMessage?.invoke(strings) as? CharSequence)?.toString()
                ).joinToString(" ")
            }
        } catch (_: Exception) {}

        if (buttonLabel.isNullOrBlank()) return hardware
        val systemRes = Resources.getSystem()

        val faceTerms = listOfNotNull(
            getFrameworkString(systemRes, "face_icon_content_description"),
            getFrameworkString(systemRes, "biometric_face_icon_description"),
            getFrameworkString(systemRes, "face_sensor_privacy_title"),
            getFrameworkString(systemRes, "face_error_not_recognized"),
            getFrameworkString(systemRes, "face_error_lockout"),
            getFrameworkString(systemRes, "face_error_lockout_permanent"),
            getFrameworkString(systemRes, "face_acquired_too_bright"),
            getFrameworkString(systemRes, "face_authenticated"),
            getFrameworkString(systemRes, "biometric_dialog_use_face"),
            getFrameworkString(systemRes, "face_unlock_recognizing")
        )

        val fingerprintTerms = listOfNotNull(
            getFrameworkString(systemRes, "fingerprint_icon_content_description"),
            getFrameworkString(systemRes, "biometric_fingerprint_icon_description"),
            getFrameworkString(systemRes, "fingerprint_setup_notification_title"),
            getFrameworkString(systemRes, "fingerprint_error_not_match"),
            getFrameworkString(systemRes, "fingerprint_error_lockout"),
            getFrameworkString(systemRes, "fingerprint_error_lockout_permanent"),
            getFrameworkString(systemRes, "fingerprint_authenticated"),
            getFrameworkString(systemRes, "biometric_dialog_use_fingerprint")
        )

        val irisTerms = listOfNotNull(
            getFrameworkString(systemRes, "iris_icon_content_description"),
            getFrameworkString(systemRes, "biometric_iris_icon_description"),
            getFrameworkString(systemRes, "iris_error_not_recognized"),
            getFrameworkString(systemRes, "iris_error_lockout")
        )

        return hardware.filter { type ->
            when (type) {
                BiometricType.FACE -> matchesLabel(buttonLabel, faceTerms)
                BiometricType.FINGERPRINT -> matchesLabel(buttonLabel, fingerprintTerms)
                BiometricType.IRIS -> matchesLabel(buttonLabel, irisTerms)
                else -> false
            }
        }.ifEmpty { hardware }
    }

    suspend fun checkBiometricAvailability(
        activity: FragmentActivity,
        allowDeviceCredentials: Boolean
    ) {
        val authenticators = getAuthenticators(allowDeviceCredentials)
        val canAuth = BiometricManager.from(activity).canAuthenticate(authenticators)
        if (canAuth != BiometricManager.BIOMETRIC_SUCCESS) {
            throw SecurityException("Biometric not available (code: ${ErrorMapper.biometricErrorName(canAuth)}) [src=availability]")
        }
    }

    internal suspend fun authenticate(
        activity: FragmentActivity,
        title: String,
        subtitle: String?,
        description: String?,
        button: NegativeButton,
        allowDeviceCredentials: Boolean,
        cryptoObject: BiometricPrompt.CryptoObject?,
        // Key operations always use STRONG, even when enforcing a prompt
        // before key creation without a CryptoObject. Only simplePrompt opts in to WEAK.
        authenticators: Int = getAuthenticators(allowDeviceCredentials)
    ): AuthenticationOutcome.Success = suspendCancellableCoroutine { cont ->
        // Key operations hold one lock for the whole process across this call
        // (KeyLifecycle), so it must always answer. androidx drops a request
        // made after the activity saved its state, without calling back, and a
        // prompt's result is lost with its activity. Refuse the first and stop
        // waiting on the second; both work again once the app is in front.
        val fragmentManager = activity.supportFragmentManager
        if (activity.isFinishing || activity.isDestroyed || fragmentManager.isStateSaved) {
            cont.resumeWithException(PromptNotInteractiveException())
            return@suspendCancellableCoroutine
        }
        val mainExecutor = ContextCompat.getMainExecutor(activity)
        val lifecycle = activity.lifecycle
        lateinit var hostDestroyed: LifecycleEventObserver
        fun settle(answer: () -> Unit) {
            lifecycle.removeObserver(hostDestroyed)
            if (cont.isActive) answer()
        }
        // A configuration change keeps the prompt and its view model, and the
        // result still arrives. Any other destruction takes both.
        hostDestroyed = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_DESTROY && !activity.isChangingConfigurations) {
                // Answer outside the lifecycle dispatch, as androidx does.
                mainExecutor.execute { settle { cont.resumeWithException(PromptNotInteractiveException()) } }
            }
        }
        lifecycle.addObserver(hostDestroyed)
        cont.invokeOnCancellation { mainExecutor.execute { lifecycle.removeObserver(hostDestroyed) } }

        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = settle {
                cont.resume(
                    AuthenticationOutcome.Success(
                        cryptoObject = result.cryptoObject,
                        authenticationType = mapAuthenticationType(result.authenticationType)
                    )
                )
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) = settle {
                cont.resumeWithException(
                    PromptException(
                        "$errString [src=prompt cred=$allowDeviceCredentials]",
                        errorCode, button
                    )
                )
            }

            override fun onAuthenticationFailed() { /* Retry */ }
        }

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setAllowedAuthenticators(authenticators)
            .apply {
                if (!subtitle.isNullOrBlank()) setSubtitle(subtitle)
                if (!description.isNullOrBlank()) setDescription(description)
                if (!(allowDeviceCredentials && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R)) {
                    setNegativeButtonText(button.text)
                }
            }
            .build()

        // The prompt that answered last is removed from the activity by a
        // transaction that may still be pending. Run it first, or androidx
        // starts this prompt on that departing fragment and loses its result.
        runCatching { fragmentManager.executePendingTransactions() }

        runCatching {
            activity.setTheme(androidx.appcompat.R.style.Theme_AppCompat_Light_DarkActionBar)
            val prompt = BiometricPrompt(activity, mainExecutor, callback)
            if (cryptoObject != null) prompt.authenticate(promptInfo, cryptoObject)
            else prompt.authenticate(promptInfo)
        }.onFailure { e ->
            settle {
                // Setup/launch failure (e.g. host is not a FragmentActivity) carries
                // no BiometricPrompt error code. Tag the source so it isn't mistaken
                // for a prompt/signing failure. Preserve CancellationException as-is
                // to retain its USER_CANCELED classification.
                val tagged = if (e is CancellationException) {
                    e
                } else {
                    SecurityException("${e.message ?: e.javaClass.simpleName} [src=launch]", e)
                }
                cont.resumeWithException(tagged)
            }
        }
    }

    fun getAuthenticators(
        allowDeviceCredentials: Boolean,
        biometricStrength: BiometricStrength = BiometricStrength.STRONG
    ): Int {
        val biometricAuth = when (biometricStrength) {
            BiometricStrength.STRONG -> BiometricManager.Authenticators.BIOMETRIC_STRONG
            BiometricStrength.WEAK -> BiometricManager.Authenticators.BIOMETRIC_WEAK
        }

        return if (allowDeviceCredentials && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            biometricAuth or BiometricManager.Authenticators.DEVICE_CREDENTIAL
        } else {
            biometricAuth
        }
    }

    private fun matchesLabel(buttonLabel: String?, terms: List<String>): Boolean {
        if (buttonLabel.isNullOrBlank() || terms.isEmpty()) return false
        return terms.any { term ->
            if (buttonLabel.contains(term, ignoreCase = true)) return@any true

            val hasCJK = term.any { Character.isIdeographic(it.code) }
            if (hasCJK) {
                (0 until term.length - 1).any { i ->
                    val bigram = term.substring(i, i + 2)
                    bigram.any { Character.isIdeographic(it.code) } &&
                            buttonLabel.contains(bigram)
                }
            } else {
                term.split("\\s+".toRegex())
                    .filter { it.length >= 3 }
                    .any { word -> buttonLabel.contains(word, ignoreCase = true) }
            }
        }
    }

    private fun mapAuthenticationType(type: Int): AuthenticationType {
        return when (type) {
            BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC -> AuthenticationType.BIOMETRIC
            BiometricPrompt.AUTHENTICATION_RESULT_TYPE_DEVICE_CREDENTIAL -> AuthenticationType.CREDENTIAL
            else -> AuthenticationType.UNKNOWN
        }
    }

    private fun getFrameworkString(res: Resources, name: String): String? {
        return try {
            val id = res.getIdentifier(name, "string", "android")
            if (id != 0) res.getString(id) else null
        } catch (_: Exception) {
            null
        }
    }
}

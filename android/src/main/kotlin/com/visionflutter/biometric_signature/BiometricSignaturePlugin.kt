package com.visionflutter.biometric_signature

import android.content.Context
import android.os.Build
import androidx.biometric.BiometricPrompt
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import kotlinx.coroutines.*
import java.security.*
import kotlin.coroutines.cancellation.CancellationException
import java.security.spec.X509EncodedKeySpec

class BiometricSignaturePlugin : FlutterPlugin, BiometricSignatureApi, ActivityAware {

    private lateinit var appContext: Context

    @Volatile
    private var activity: FlutterFragmentActivity? = null

    private val pluginJob = SupervisorJob()
    private val pluginScope = CoroutineScope(Dispatchers.Main.immediate + pluginJob)

    private lateinit var fileIOHelper: FileIOHelper
    private lateinit var keyManager: KeyManager
    private lateinit var cryptoOperations: CryptoOperations
    private lateinit var biometricPromptHelper: BiometricPromptHelper
    private lateinit var xWingKeyStore: XWingKeyStore

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        appContext = binding.applicationContext

        fileIOHelper = FileIOHelper(appContext)
        keyManager = KeyManager(appContext, fileIOHelper)
        cryptoOperations = CryptoOperations(fileIOHelper)
        biometricPromptHelper = BiometricPromptHelper(appContext)
        xWingKeyStore = XWingKeyStore(fileIOHelper)

        BiometricSignatureApi.setUp(binding.binaryMessenger, this)
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        BiometricSignatureApi.setUp(binding.binaryMessenger, null)
        pluginJob.cancel()
    }

    override fun onAttachedToActivity(binding: ActivityPluginBinding) {
        activity = binding.activity as? FlutterFragmentActivity
    }

    override fun onDetachedFromActivity() {
        activity = null
    }

    override fun onDetachedFromActivityForConfigChanges() = onDetachedFromActivity()
    override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) =
        onAttachedToActivity(binding)

    // ==================== BiometricSignatureApi Implementation ====================

    override fun biometricAuthAvailable(
        biometricStrength: BiometricStrength?,
        callback: (Result<BiometricAvailability>) -> Unit
    ) {
        val availability = try {
            biometricAvailability(biometricStrength)
        } catch (_: Exception) {
            unavailable("BIOMETRIC_STATUS_UNKNOWN", emptyList())
        }
        callback(Result.success(availability))
    }

    private fun unavailable(reason: String, hardware: List<BiometricType>) =
        BiometricAvailability(
            canAuthenticate = false,
            hasEnrolledBiometrics = false,
            availableBiometrics = emptyList(),
            reason = reason,
            biometricHardware = hardware
        )

    private fun biometricAvailability(biometricStrength: BiometricStrength?): BiometricAvailability {
        val hardware = biometricPromptHelper.detectBiometricHardware()
        val act = activity ?: return unavailable("NO_ACTIVITY", hardware)

        val authenticators = biometricPromptHelper.getAuthenticators(
            allowDeviceCredentials = false,
            biometricStrength = biometricStrength ?: BiometricStrength.STRONG
        )
        val manager = androidx.biometric.BiometricManager.from(act)
        val canAuth = manager.canAuthenticate(authenticators)

        val canAuthenticate = canAuth == androidx.biometric.BiometricManager.BIOMETRIC_SUCCESS
        val hasEnrolledBiometrics = canAuth != androidx.biometric.BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED &&
                canAuth != androidx.biometric.BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE &&
                canAuth != androidx.biometric.BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE

        val biometricTypes = if (canAuthenticate) {
            biometricPromptHelper.detectBiometricTypes(manager, authenticators, hardware)
        } else {
            emptyList()
        }
        val reason = if (!canAuthenticate) ErrorMapper.biometricErrorName(canAuth) else null

        return BiometricAvailability(
            canAuthenticate = canAuthenticate,
            hasEnrolledBiometrics = hasEnrolledBiometrics,
            availableBiometrics = biometricTypes,
            reason = reason,
            biometricHardware = hardware
        )
    }

    override fun createKeys(
        keyAlias: String?,
        config: CreateKeysConfig?,
        keyFormat: KeyFormat,
        promptMessage: String?,
        callback: (Result<KeyCreationResult>) -> Unit
    ) {
        pluginScope.launchKeyOperation {
            // Read once the lock is held: an activity read before waiting for
            // it may have been replaced or destroyed meanwhile.
            val act = activity
            if (act == null) {
                callback(
                    Result.success(
                        KeyCreationResult(
                            code = BiometricError.UNKNOWN,
                            error = "Foreground activity required"
                        )
                    )
                )
                return@launchKeyOperation
            }
            try {
                val aliasError = Constants.validateNewKeyAlias(keyAlias)
                if (aliasError != null) {
                    callback(
                        Result.success(
                            KeyCreationResult(
                                code = BiometricError.INVALID_INPUT,
                                error = aliasError
                            )
                        )
                    )
                    return@launchKeyOperation
                }

                // Checked before the attestation pre-checks below so an existing
                // key reports keyAlreadyExists rather than an attestation error.
                val failIfExists = config?.failIfExists ?: false

                if (failIfExists) {
                    val exists = withContext(Dispatchers.IO) { keyManager.keyExistsForAlias(keyAlias) }
                    if (exists) {
                        callback(
                            Result.success(
                                KeyCreationResult(
                                    code = BiometricError.KEY_ALREADY_EXISTS,
                                    error = "A key with this alias already exists"
                                )
                            )
                        )
                        return@launchKeyOperation
                    }
                }

                val requireHardwareBacked = config?.requireHardwareBacked ?: false
                val unlockedDeviceRequired = config?.unlockedDeviceRequired ?: false
                if (unlockedDeviceRequired) {
                    val failure = unlockedDeviceRequiredFailure(Build.VERSION.SDK_INT, isDeviceSecure())
                    if (failure != null) {
                        callback(Result.success(failure))
                        return@launchKeyOperation
                    }
                }

                // Attestation is an explicit security opt-in: invalid requests
                // hard-fail before any key material is touched, in every mode
                // but DISABLED, which ignores the challenge altogether.
                val attestationMode = config?.attestationMode ?: AttestationMode.ENFORCE_ON_CHALLENGE
                val attestationChallenge = config?.attestationChallenge
                    ?.takeIf { attestationMode != AttestationMode.DISABLED }
                if (attestationChallenge != null) {
                    if (attestationChallenge.isEmpty() || attestationChallenge.size > 128) {
                        callback(
                            Result.success(
                                KeyCreationResult(
                                    code = BiometricError.INVALID_INPUT,
                                    error = "attestationChallenge must be between 1 and 128 bytes"
                                )
                            )
                        )
                        return@launchKeyOperation
                    }
                    // Modes that fall back are handled by KeyManager after the
                    // prompt, like any other attestation failure.
                    val unsupported = attestationRequiresApi24Failure()
                    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N &&
                        !attestationMode.allowsFallback(unsupported)
                    ) {
                        callback(Result.success(unsupported.toCreationResult()))
                        return@launchKeyOperation
                    }
                }

                // What to create is the first of config.keyTypes this device
                // supports that can decrypt with one of
                // config.decryptionAlgorithms, if any are asked for. That is
                // settled here, before any prompt and before the existing key
                // for the alias is deleted, so a request nothing satisfies
                // changes nothing, and no type outside the lists is created.
                val keyTypes = config?.keyTypes ?: listOf(KeyType.RSA2048)
                val decryptionAlgorithms = config?.decryptionAlgorithms.orEmpty()
                if (keyTypes.isEmpty()) {
                    callback(
                        Result.success(
                            KeyCreationResult(
                                code = BiometricError.INVALID_INPUT,
                                error = "keyTypes must name at least one key type"
                            )
                        )
                    )
                    return@launchKeyOperation
                }
                val xWingSupported by lazy { XWingNative.isAvailable }
                val selection = withContext(Dispatchers.IO) {
                    selectKey(
                        keyTypes,
                        decryptionAlgorithms,
                        isKeyTypeSupported = keyManager::isKeyTypeSupported,
                        isXWingSupported = { xWingSupported },
                        decryptsClassically = { keyAlgorithmSpecFor(it).supportsDecryption }
                    )
                }
                if (selection == null) {
                    callback(
                        Result.success(
                            KeyCreationResult(
                                code = BiometricError.NOT_SUPPORTED,
                                error = unsupportedRequestMessage(keyTypes, decryptionAlgorithms)
                            )
                        )
                    )
                    return@launchKeyOperation
                }
                val algorithmSpec = keyAlgorithmSpecFor(selection.keyType)
                val xWing = selection.decryptionAlgorithm == DecryptionAlgorithm.X_WING
                // ECIES still stores files using the legacy naming scheme.
                if (selection.decryptionAlgorithm == DecryptionAlgorithm.CLASSICAL && !algorithmSpec.isRsa &&
                    !safeKeyFilename(Constants.ecWrappedFilename(keyAlias))
                ) {
                    callback(Result.success(KeyCreationResult(
                        code = BiometricError.INVALID_INPUT, error = "Invalid key alias"
                    )))
                    return@launchKeyOperation
                }

                val useDeviceCredentials = config?.useDeviceCredentials ?: false
                // Whether the signing key itself decrypts (RSA), or gets a
                // software ECIES key beside it (P-256). Never with X-Wing.
                val enableDecryption = selection.decryptionAlgorithm == DecryptionAlgorithm.CLASSICAL
                // Defaults to `true` on every platform, matching AndroidKeyStore's
                // own default for auth-bound keys.
                val invalidateOnEnrollment = config?.setInvalidatedByBiometricEnrollment ?: true
                val requireAuthentication = config?.requireAuthentication ?: true
                // A non-interactive key (requireAuthentication == false) must never
                // prompt, not even at creation time, regardless of enforceBiometric.
                val enforceBiometric = (config?.enforceBiometric ?: false) && requireAuthentication

                val prompt = promptTitle(promptMessage, default = "Authenticate to create keys")
                val promptSubtitle = config?.promptSubtitle
                val promptDescription = config?.promptDescription
                val button = NegativeButton(config?.cancelButtonText, config?.fallbackButtonText, useDeviceCredentials)

                // Before any prompt, and before the existing key is deleted.
                if (requireAuthentication) {
                    checkAuthenticationPolicy(act, useDeviceCredentials, invalidateOnEnrollment)
                }

                // An RSA key decrypts by itself. An EC key can't, so decryption
                // there means hybrid mode: a second, software ECIES key.
                if (enableDecryption && !algorithmSpec.isRsa) {
                    createHybridEcKeys(
                        act,
                        algorithmSpec,
                        keyAlias,
                        callback,
                        useDeviceCredentials,
                        invalidateOnEnrollment,
                        keyFormat,
                        prompt,
                        promptSubtitle,
                        promptDescription,
                        button,
                        requireAuthentication,
                        attestationChallenge,
                        attestationMode,
                        requireHardwareBacked,
                        unlockedDeviceRequired
                    )
                } else {
                    createSigningKeys(
                        act,
                        algorithmSpec,
                        keyAlias,
                        callback,
                        useDeviceCredentials,
                        invalidateOnEnrollment,
                        enableDecryption,
                        xWing,
                        enforceBiometric,
                        keyFormat,
                        prompt,
                        promptSubtitle,
                        promptDescription,
                        button,
                        requireAuthentication,
                        attestationChallenge,
                        attestationMode,
                        requireHardwareBacked,
                        unlockedDeviceRequired
                    )
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: KeyAttestationException) {
                // Typed at the one call path that can produce it, instead of a
                // global ProviderException mapping that would reclassify
                // unrelated keystore errors in the sign/decrypt paths.
                // Transient failures (e.g. attestation keys not provisioned yet)
                // are retryable, so they must not read as "never supported".
                callback(Result.success(e.toCreationResult()))
            } catch (e: Exception) {
                callback(
                    Result.success(
                        KeyCreationResult(
                            code = ErrorMapper.mapToBiometricError(e),
                            error = ErrorMapper.safeErrorMessage(e)
                        )
                    )
                )
            }
        }
    }

    /**
     * If the Keystore refuses every key that needs authentication this way,
     * throws the reason. The Keystore decides, so a sensor that is only
     * unavailable for now doesn't stop a key from being created.
     */
    private suspend fun checkAuthenticationPolicy(
        activity: FlutterFragmentActivity,
        useDeviceCredentials: Boolean,
        invalidateOnEnrollment: Boolean
    ) {
        try {
            withContext(Dispatchers.IO) {
                keyManager.checkAuthenticationPolicy(useDeviceCredentials, invalidateOnEnrollment)
            }
        } catch (e: InvalidAlgorithmParameterException) {
            if (!isDeviceSecure()) throw NoScreenLockException()
            biometricPromptHelper.checkBiometricAvailability(activity, useDeviceCredentials)
            throw e
        }
    }

    /** Creates the signer and its optional X-Wing decryption key as one operation. */
    private suspend fun createSigningKeys(
        activity: FlutterFragmentActivity,
        algorithmSpec: KeyAlgorithmSpec,
        keyAlias: String?,
        callback: (Result<KeyCreationResult>) -> Unit,
        useDeviceCredentials: Boolean,
        invalidateOnEnrollment: Boolean,
        enableDecryption: Boolean,
        xWing: Boolean,
        enforceBiometric: Boolean,
        keyFormat: KeyFormat,
        promptMessage: String,
        promptSubtitle: String?,
        promptDescription: String?,
        button: NegativeButton,
        requireAuthentication: Boolean,
        attestationChallenge: ByteArray?,
        attestationMode: AttestationMode,
        requireHardwareBacked: Boolean,
        unlockedDeviceRequired: Boolean
    ) {
        var authType: AuthenticationType? = null
        if (enforceBiometric) {
            biometricPromptHelper.checkBiometricAvailability(activity, useDeviceCredentials)
            val outcome = biometricPromptHelper.authenticate(
                activity, promptMessage, promptSubtitle, promptDescription, button,
                useDeviceCredentials, null
            )
            authType = outcome.authenticationType
        }

        var replaced = false
        val response = try {
            withContext(Dispatchers.IO) {
                fun replace() {
                    keyManager.deleteKeysForAlias(keyAlias, stagingXWing = xWing)
                    replaced = true
                }
                fun generateSigner() = keyManager.generateSigningKeyInKeyStore(
                    algorithmSpec, keyAlias, useDeviceCredentials, invalidateOnEnrollment,
                    enableDecryption, requireAuthentication, attestationChallenge, attestationMode,
                    unlockedDeviceRequired
                )
                val (generated, record) = if (xWing) {
                    xWingKeyStore.create(
                        keyAlias, useDeviceCredentials, invalidateOnEnrollment, requireAuthentication,
                        ::replace, ::generateSigner, unlockedDeviceRequired
                    )
                } else {
                    replace()
                    generateSigner() to null
                }
                val securityLevel = keyManager.describeKey(generated.keyPair.private).securityLevel
                if (requireHardwareBacked) {
                    if (!isHardwareBackedSecurityLevel(securityLevel)) {
                        throw KeyPolicyUnsupportedException("Hardware-backed key storage is not available on this device")
                    }
                    if (xWing) {
                        val wrapKey = xWingKeyStore.load(keyAlias, generated.keyPair.public)?.wrapKey
                        val wrapLevel = wrapKey?.let { keyManager.secretKeySecurityLevel(it) }
                        if (!isHardwareBackedSecurityLevel(wrapLevel)) {
                            throw KeyPolicyUnsupportedException("Hardware-backed wrap key storage is not available on this device")
                        }
                    }
                }
                val result = buildKeyResponse(
                    generated.keyPair.public,
                    keyFormat,
                    decrypts = enableDecryption && algorithmSpec.isRsa,
                    authenticationType = authType,
                    attestationCertificateChain = generated.attestationCertChain,
                    attestationFailure = generated.attestationFailure,
                    securityLevel = securityLevel
                )
                if (record == null) result else result.copy(
                    decryptingPublicKey = FormatUtils.formatOutput(record.spki, keyFormat).value,
                    decryptionAlgorithm = DecryptionAlgorithm.X_WING,
                    isHybridMode = true
                )
            }
        } catch (e: Exception) {
            // Cancellation may be delivered after IO completed but before its
            // result reached this coroutine. Still hold the lifecycle lock.
            if (replaced) withContext(NonCancellable + Dispatchers.IO) { keyManager.deleteKeysForAlias(keyAlias) }
            throw e
        }
        callback(Result.success(response))
    }

    /** Creates a P-256 signer and the software ECIES key that decrypts beside it. */
    private suspend fun createHybridEcKeys(
        activity: FlutterFragmentActivity,
        algorithmSpec: KeyAlgorithmSpec,
        keyAlias: String?,
        callback: (Result<KeyCreationResult>) -> Unit,
        useDeviceCredentials: Boolean,
        invalidateOnEnrollment: Boolean,
        keyFormat: KeyFormat,
        promptMessage: String,
        promptSubtitle: String?,
        promptDescription: String?,
        button: NegativeButton,
        requireAuthentication: Boolean,
        attestationChallenge: ByteArray?,
        attestationMode: AttestationMode,
        requireHardwareBacked: Boolean,
        unlockedDeviceRequired: Boolean
    ) {
        // Creating this kind of key always prompts if using it does, with or
        // without enforceBiometric. Ask before anything stored changes, so an
        // existing key survives a prompt that is declined or can't be shown.
        var authType = AuthenticationType.UNKNOWN
        if (requireAuthentication) {
            biometricPromptHelper.checkBiometricAvailability(activity, useDeviceCredentials)
            authType = biometricPromptHelper.authenticate(
                activity, promptMessage, promptSubtitle, promptDescription, button,
                useDeviceCredentials, null
            ).authenticationType
        }

        // Set once the existing key is gone. Until then a failure, or a
        // cancellation that stops the block before it runs, must not clean up.
        var keyGenerationStarted = false
        val response = try {
            withContext(Dispatchers.IO) {
                val decryptionKey = cryptoOperations.generateSealedEcKey()
                try {
                    keyManager.deleteKeysForAlias(keyAlias)
                    keyGenerationStarted = true
                    // Only the keystore EC signing key can carry an attestation
                    // chain; the software decryption key cannot be attested.
                    val signingKey = keyManager.generateSigningKeyInKeyStore(
                        algorithmSpec,
                        keyAlias,
                        useDeviceCredentials,
                        invalidateOnEnrollment,
                        enableDecryption = false,
                        requireAuthentication,
                        attestationChallenge,
                        attestationMode,
                        unlockedDeviceRequired
                    )
                    keyManager.importMasterKey(
                        keyAlias, decryptionKey.wrapKey,
                        useDeviceCredentials, invalidateOnEnrollment, requireAuthentication,
                        unlockedDeviceRequired
                    )
                    val securityLevel = keyManager.describeKey(signingKey.keyPair.private).securityLevel
                    if (requireHardwareBacked) {
                        if (!isHardwareBackedSecurityLevel(securityLevel) ||
                            !isHardwareBackedSecurityLevel(keyManager.masterKeySecurityLevel(keyAlias))
                        ) {
                            throw KeyPolicyUnsupportedException("Hardware-backed key storage is not available on this device")
                        }
                    }
                    fileIOHelper.writeFileAtomic(Constants.ecWrappedFilename(keyAlias), decryptionKey.wrappedPrivateKey)
                    fileIOHelper.writeFileAtomic(Constants.ecPubFilename(keyAlias), decryptionKey.publicKey.encoded)

                    buildKeyResponse(
                        publicKey = signingKey.keyPair.public,
                        format = keyFormat,
                        decryptingKey = decryptionKey.publicKey,
                        authenticationType = authType,
                        attestationCertificateChain = signingKey.attestationCertChain,
                        attestationFailure = signingKey.attestationFailure,
                        securityLevel = securityLevel
                    )
                } finally {
                    decryptionKey.wrapKey.fill(0)
                }
            }
        } catch (e: Exception) {
            // Never leave a signing-only key, or half a pair, under the alias.
            // Cancellation may be delivered after both keys were created.
            if (keyGenerationStarted) withContext(NonCancellable + Dispatchers.IO) { keyManager.deleteKeysForAlias(keyAlias) }
            throw e
        }
        callback(Result.success(response))
    }

    override fun createSignature(
        payload: String,
        keyAlias: String?,
        config: CreateSignatureConfig?,
        signatureFormat: SignatureFormat,
        keyFormat: KeyFormat,
        promptMessage: String?,
        callback: (Result<SignatureResult>) -> Unit
    ) {
        if (payload.isBlank()) {
            callback(
                Result.success(
                    SignatureResult(
                        code = BiometricError.INVALID_INPUT,
                        error = "Payload is required"
                    )
                )
            )
            return
        }
        if (payload.length > Constants.MAX_PAYLOAD_BYTES) {
            callback(
                Result.success(
                    SignatureResult(
                        code = BiometricError.INVALID_INPUT,
                        error = "Payload exceeds maximum supported size"
                    )
                )
            )
            return
        }
        val payloadBytes = payload.toByteArray(Charsets.UTF_8)
        if (payloadBytes.size > Constants.MAX_PAYLOAD_BYTES) {
            payloadBytes.fill(0)
            callback(
                Result.success(
                    SignatureResult(
                        code = BiometricError.INVALID_INPUT,
                        error = "Payload exceeds maximum supported size"
                    )
                )
            )
            return
        }
        createSignatureInternal(
            payloadBytes,
            keyAlias,
            config,
            signatureFormat,
            keyFormat,
            promptMessage,
            callback,
            wipePayload = true
        )
    }

    override fun createSignatureFromBytes(
        payload: ByteArray,
        keyAlias: String?,
        config: CreateSignatureConfig?,
        signatureFormat: SignatureFormat,
        keyFormat: KeyFormat,
        promptMessage: String?,
        callback: (Result<SignatureResult>) -> Unit
    ) {
        if (payload.isEmpty()) {
            callback(
                Result.success(
                    SignatureResult(
                        code = BiometricError.INVALID_INPUT,
                        error = "Payload is required"
                    )
                )
            )
            return
        }
        if (payload.size > Constants.MAX_PAYLOAD_BYTES) {
            callback(
                Result.success(
                    SignatureResult(
                        code = BiometricError.INVALID_INPUT,
                        error = "Payload exceeds maximum supported size"
                    )
                )
            )
            return
        }
        createSignatureInternal(payload, keyAlias, config, signatureFormat, keyFormat, promptMessage, callback)
    }

    private fun createSignatureInternal(
        payloadBytes: ByteArray,
        keyAlias: String?,
        config: CreateSignatureConfig?,
        signatureFormat: SignatureFormat,
        keyFormat: KeyFormat,
        promptMessage: String?,
        callback: (Result<SignatureResult>) -> Unit,
        wipePayload: Boolean = false
    ) {
        if (payloadBytes.isEmpty()) {
            callback(
                Result.success(
                    SignatureResult(
                        code = BiometricError.INVALID_INPUT,
                        error = "Payload is required"
                    )
                )
            )
            return
        }
        if (payloadBytes.size > Constants.MAX_PAYLOAD_BYTES) {
            if (wipePayload) payloadBytes.fill(0)
            callback(
                Result.success(
                    SignatureResult(
                        code = BiometricError.INVALID_INPUT,
                        error = "Payload exceeds maximum supported size"
                    )
                )
            )
            return
        }

        pluginScope.launchKeyOperation {
            try {
                withContext(Dispatchers.IO) {
                    // A signer from another generation must never vouch for
                    // an incomplete or differently bound decryption key.
                    val xWing = xWingKeyStore.load(keyAlias)
                    val mode = keyManager.inferKeyModeFromKeystore(keyAlias) ?: throw KeyNotFoundException("Signing key not found")
                    config?.keyUseRequirements?.let { keyManager.enforceKeyUse(keyAlias, it, xWing, mode) }
                }
                val allowDeviceCredentials = config?.allowDeviceCredentials ?: false

                // Non-interactive key: the keystore key has no user-authentication
                // requirement, so sign directly without showing a BiometricPrompt.
                if (!keyManager.isUserAuthenticationRequired(keyAlias)) {
                    // Even without a prompt, the keystore operation opened at
                    // prepareSignature() can be pruned before sign() finishes:
                    // a backgrounded app's non-auth operation has the lowest
                    // pruning resistance, so keystore2 may evict it the moment
                    // any other operation needs a slot (INVALID_OPERATION_HANDLE
                    // / "outcome: Pruned"). The key is intact, so re-running
                    // begin() + finish() once recovers it.
                    var attempt = 0
                    var signatureBytes: ByteArray? = null
                    while (signatureBytes == null) {
                        try {
                            signatureBytes = withContext(Dispatchers.IO) {
                                val (signature, _) = cryptoOperations.prepareSignature(keyAlias)
                                try {
                                    signature.update(payloadBytes)
                                    signature.sign()
                                } catch (e: IllegalArgumentException) {
                                    throw IllegalArgumentException("Invalid payload", e)
                                }
                            }
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            if (attempt < 1 && ErrorMapper.isPrunedOperationError(e)) {
                                attempt++
                                continue
                            }
                            throw e
                        }
                    }
                    val publicKey = cryptoOperations.getSigningPublicKey(keyAlias)
                    val response = buildSignatureResponse(
                        signatureBytes,
                        publicKey,
                        signatureFormat,
                        keyFormat,
                        AuthenticationType.UNKNOWN
                    )
                    callback(Result.success(response))
                    return@launchKeyOperation
                }

                // Only the BiometricPrompt path below needs an activity. A key without a
                // user-authentication requirement is signed above, which also works from a
                // background engine with no activity attached.
                val act = activity
                if (act == null) {
                    callback(
                        Result.success(
                            SignatureResult(
                                code = BiometricError.UNKNOWN,
                                error = "Foreground activity required"
                            )
                        )
                    )
                    return@launchKeyOperation
                }

                // The Keystore signing operation is opened at prepareSignature() and
                // held open across the entire BiometricPrompt interaction. While a
                // device-credential (PIN/pattern) prompt is showing, this app is in the
                // background, so the operation has the lowest pruning resistance and
                // Android keystore2 can evict it (INVALID_OPERATION_HANDLE / "outcome:
                // Pruned") the moment any other operation needs a slot. The key itself
                // is intact, so re-running begin() + auth() + finish() once recovers it.
                var attempt = 0
                var signatureBytes: ByteArray? = null
                var resultAuthType: AuthenticationType = AuthenticationType.UNKNOWN
                while (signatureBytes == null) {
                    try {
                        val (_, cryptoObject) = withContext(Dispatchers.IO) {
                            cryptoOperations.prepareSignature(keyAlias)
                        }

                        biometricPromptHelper.checkBiometricAvailability(act, allowDeviceCredentials)

                        val successOutcome = biometricPromptHelper.authenticate(
                            act, promptTitle(promptMessage), config?.promptSubtitle, config?.promptDescription,
                            NegativeButton(config?.cancelButtonText, config?.fallbackButtonText, allowDeviceCredentials), allowDeviceCredentials, cryptoObject
                        )

                        val authenticatedCrypto = successOutcome.cryptoObject
                        signatureBytes = withContext(Dispatchers.IO) {
                            val sig = authenticatedCrypto?.signature
                                ?: throw SecurityException("Biometric authentication did not return an authenticated signature")
                            try {
                                sig.update(payloadBytes)
                                sig.sign()
                            } catch (e: IllegalArgumentException) {
                                throw IllegalArgumentException("Invalid payload", e)
                            }
                        }
                        resultAuthType = successOutcome.authenticationType
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        if (attempt < 1 && ErrorMapper.isPrunedOperationError(e)) {
                            attempt++
                            continue
                        }
                        throw e
                    }
                }

                val publicKey = cryptoOperations.getSigningPublicKey(keyAlias)
                val response =
                    buildSignatureResponse(signatureBytes, publicKey, signatureFormat, keyFormat, resultAuthType)
                callback(Result.success(response))

            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                callback(
                    Result.success(
                        SignatureResult(
                            code = ErrorMapper.mapToBiometricError(e),
                            error = ErrorMapper.safeErrorMessage(e)
                        )
                    )
                )
            } finally {
                if (wipePayload) payloadBytes.fill(0)
            }
        }
    }

    override fun decrypt(
        payload: String,
        keyAlias: String?,
        payloadFormat: PayloadFormat,
        config: DecryptConfig?,
        promptMessage: String?,
        callback: (Result<DecryptResult>) -> Unit
    ) {
        if (payload.isBlank()) {
            callback(Result.success(DecryptResult(code = BiometricError.INVALID_INPUT, error = "Payload is required")))
            return
        }
        if (payload.length.toLong() > (Constants.MAX_PAYLOAD_BYTES * 2L) + 1024L) {
            callback(
                Result.success(
                    DecryptResult(
                        code = BiometricError.INVALID_INPUT,
                        error = "Payload exceeds maximum supported size"
                    )
                )
            )
            return
        }
        // Decode it up front too, so malformed input is reported before any key
        // access or prompt.
        val encryptedBytes = try {
            FormatUtils.parsePayload(payload, payloadFormat)
        } catch (e: IllegalArgumentException) {
            null
        }
        if (encryptedBytes == null || encryptedBytes.isEmpty()) {
            callback(Result.success(DecryptResult(code = BiometricError.INVALID_INPUT, error = "Invalid payload")))
            return
        }
        if (encryptedBytes.size > Constants.MAX_PAYLOAD_BYTES) {
            callback(
                Result.success(
                    DecryptResult(
                        code = BiometricError.INVALID_INPUT,
                        error = "Payload exceeds maximum supported size"
                    )
                )
            )
            return
        }

        decryptPayload(encryptedBytes, keyAlias, config, promptMessage, asText = true, callback)
    }

    /**
     * Decrypts [encryptedBytes] with the key stored for [keyAlias]: what
     * `decrypt` and `decryptBytes` share once the payload is decoded.
     * [asText] says which of the two results the caller gets (see
     * [decryptedResult]).
     */
    private fun decryptPayload(
        encryptedBytes: ByteArray,
        keyAlias: String?,
        config: DecryptConfig?,
        promptMessage: String?,
        asText: Boolean,
        callback: (Result<DecryptResult>) -> Unit
    ) {
        if (encryptedBytes.size > Constants.MAX_PAYLOAD_BYTES) {
            callback(
                Result.success(
                    DecryptResult(
                        code = BiometricError.INVALID_INPUT,
                        error = "Payload exceeds maximum supported size"
                    )
                )
            )
            return
        }
        val info = config?.info ?: ByteArray(0)
        if (info.size > MAX_HPKE_INFO_BYTES) {
            callback(
                Result.success(
                    DecryptResult(
                        code = BiometricError.INVALID_INPUT,
                        error = "info must be at most $MAX_HPKE_INFO_BYTES bytes"
                    )
                )
            )
            return
        }

        pluginScope.launchKeyOperation {
            try {
                // An alias with an X-Wing key decrypts with it and with
                // nothing else, whatever its signing key could do.
                val xWingKey = withContext(Dispatchers.IO) {
                    val stored = xWingKeyStore.load(keyAlias)
                    config?.keyUseRequirements?.let {
                        val mode = keyManager.inferKeyModeFromKeystore(keyAlias) ?: throw KeyNotFoundException("Keys not found")
                        keyManager.enforceKeyUse(keyAlias, it, stored, mode)
                    }
                    stored
                }
                if (xWingKey != null) {
                    decryptWithXWingKey(xWingKey, encryptedBytes, config, info, promptMessage, asText, callback)
                    return@launchKeyOperation
                }

                val mode = keyManager.inferKeyModeFromKeystore(keyAlias) ?: throw KeyNotFoundException("Keys not found")

                if (mode == KeyMode.EC_SIGN_ONLY) {
                    throw SecurityException("Decryption not enabled for EC signing-only mode")
                }
                if (mode == KeyMode.ML_DSA) {
                    callback(
                        Result.success(
                            DecryptResult(
                                code = BiometricError.NOT_SUPPORTED,
                                error = "ML-DSA keys can only sign"
                            )
                        )
                    )
                    return@launchKeyOperation
                }

                // `info` is an HPKE input. RSA-OAEP and ECIES, as this plugin
                // uses them, have nothing to bind it to, and ignoring it would
                // let a caller believe the ciphertext was tied to it.
                if (info.isNotEmpty()) {
                    callback(
                        Result.success(
                            DecryptResult(
                                code = BiometricError.INVALID_INPUT,
                                error = "info is only supported for X-Wing keys"
                            )
                        )
                    )
                    return@launchKeyOperation
                }

                // Non-interactive key: decrypt directly without a BiometricPrompt.
                val allowLegacyRsaPkcs1 = config?.allowLegacyRsaPkcs1 != false
                if (!keyManager.isUserAuthenticationRequired(keyAlias)) {
                    val data = withContext(Dispatchers.IO) {
                        when (mode) {
                            KeyMode.RSA -> {
                                val keyStore = KeyStore.getInstance(Constants.KEYSTORE_PROVIDER).apply { load(null) }
                                val alias = Constants.biometricKeyAlias(keyAlias)
                                val entry = keyStore.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
                                    ?: throw KeyNotFoundException("RSA key not found")
                                // Same parameters as the prompted path (decryptRsa).
                                val cipher = openRsaDecryptCipher(
                                    entry.privateKey,
                                    allowLegacyPkcs1 = allowLegacyRsaPkcs1
                                )
                                cipher.doFinal(encryptedBytes)
                            }

                            KeyMode.HYBRID_EC -> {
                                val cipher = cryptoOperations.getCipherForDecryption(keyAlias)
                                    ?: throw KeyNotFoundException("Decryption keys not found")
                                cryptoOperations.performEciesDecryption(keyAlias, cipher, encryptedBytes)
                            }

                            else -> throw SecurityException("Unsupported decryption mode")
                        }
                    }
                    deliverDecrypted(data, asText, AuthenticationType.UNKNOWN, callback)
                    return@launchKeyOperation
                }

                // Only the BiometricPrompt path below needs an activity. Decryption with a key
                // that requires no user authentication is handled above, which also works
                // from a background engine with no activity attached.
                val act = activity
                if (act == null) {
                    callback(
                        Result.success(
                            DecryptResult(
                                code = BiometricError.UNKNOWN,
                                error = "Foreground activity required"
                            )
                        )
                    )
                    return@launchKeyOperation
                }

                val allowDeviceCredentials = config?.allowDeviceCredentials ?: false
                val prompt = promptTitle(promptMessage)
                val subtitle = config?.promptSubtitle
                val description = config?.promptDescription
                val button = NegativeButton(config?.cancelButtonText, config?.fallbackButtonText, allowDeviceCredentials)

                val success = when (mode) {
                    KeyMode.RSA -> decryptRsa(
                        act,
                        keyAlias,
                        encryptedBytes,
                        prompt,
                        subtitle,
                        description,
                        button,
                        allowDeviceCredentials,
                        allowLegacyRsaPkcs1
                    )

                    KeyMode.HYBRID_EC -> decryptHybridEc(
                        act,
                        keyAlias,
                        encryptedBytes,
                        prompt,
                        subtitle,
                        description,
                        button,
                        allowDeviceCredentials
                    )

                    else -> throw SecurityException("Unsupported decryption mode")
                }

                deliverDecrypted(success.data, asText, success.authenticationType, callback)

            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                callback(
                    Result.success(
                        DecryptResult(
                            code = ErrorMapper.mapToBiometricError(e),
                            error = ErrorMapper.safeErrorMessage(e)
                        )
                    )
                )
            }
        }
    }

    private class DecryptSuccess(val data: ByteArray, val authenticationType: AuthenticationType)

    private suspend fun decryptRsa(
        activity: FlutterFragmentActivity,
        keyAlias: String?,
        encryptedBytes: ByteArray,
        prompt: String,
        subtitle: String?,
        description: String?,
        button: NegativeButton,
        allowDeviceCredentials: Boolean,
        allowLegacyRsaPkcs1: Boolean
    ): DecryptSuccess {
        val cipher = withContext(Dispatchers.IO) {
            val keyStore = KeyStore.getInstance(Constants.KEYSTORE_PROVIDER).apply { load(null) }
            val alias = Constants.biometricKeyAlias(keyAlias)
            val entry = keyStore.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
                ?: throw KeyNotFoundException("RSA key not found")
            openRsaDecryptCipher(entry.privateKey, allowLegacyPkcs1 = allowLegacyRsaPkcs1)
        }

        biometricPromptHelper.checkBiometricAvailability(activity, allowDeviceCredentials)

        val successOutcome = biometricPromptHelper.authenticate(
            activity, prompt, subtitle, description, button, allowDeviceCredentials,
            BiometricPrompt.CryptoObject(cipher)
        )

        val decrypted = withContext(Dispatchers.IO) {
            val authenticatedCipher = successOutcome.cryptoObject?.cipher
                ?: throw SecurityException("Authentication failed - no cipher returned")
            authenticatedCipher.doFinal(encryptedBytes)
        }

        return DecryptSuccess(decrypted, successOutcome.authenticationType)
    }

    private suspend fun decryptHybridEc(
        activity: FlutterFragmentActivity,
        keyAlias: String?,
        encryptedBytes: ByteArray,
        prompt: String,
        subtitle: String?,
        description: String?,
        button: NegativeButton,
        allowDeviceCredentials: Boolean
    ): DecryptSuccess {
        val cipher = withContext(Dispatchers.IO) { cryptoOperations.getCipherForDecryption(keyAlias) }
            ?: throw KeyNotFoundException("Decryption keys not found")
        // Reject input that can't be an ECIES payload before prompting for it.
        cryptoOperations.requireEciesPayload(encryptedBytes)

        biometricPromptHelper.checkBiometricAvailability(activity, allowDeviceCredentials)

        val successOutcome = biometricPromptHelper.authenticate(
            activity, prompt, subtitle, description, button, allowDeviceCredentials,
            BiometricPrompt.CryptoObject(cipher)
        )

        val data = withContext(Dispatchers.IO) {
            val authenticatedCipher = successOutcome.cryptoObject?.cipher
                ?: throw SecurityException("Authentication failed - no cipher returned")
            cryptoOperations.performEciesDecryption(keyAlias, authenticatedCipher, encryptedBytes)
        }

        return DecryptSuccess(data, successOutcome.authenticationType)
    }

    override fun deleteKeys(keyAlias: String?, callback: (Result<Boolean>) -> Unit) {
        delete(callback) { keyManager.deleteKeysForAlias(keyAlias) }
    }

    override fun deleteAllKeys(callback: (Result<Boolean>) -> Unit) {
        delete(callback) { keyManager.deleteAllKeys() }
    }

    private fun delete(callback: (Result<Boolean>) -> Unit, operation: () -> Unit) {
        pluginScope.launchKeyOperation {
            val success = try {
                withContext(Dispatchers.IO) { operation() }
                true
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                false
            }
            callback(Result.success(success))
        }
    }

    override fun listKeyAliases(callback: (Result<List<String?>>) -> Unit) {
        pluginScope.launchKeyOperation {
            val aliases = try {
                withContext(Dispatchers.IO) { keyManager.listUserAliases() }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                callback(Result.failure(FlutterError("notAvailable", "Could not list key aliases")))
                return@launchKeyOperation
            }
            callback(Result.success(aliases))
        }
    }

    override fun getKeyInfo(
        keyAlias: String?,
        checkValidity: Boolean,
        keyFormat: KeyFormat,
        callback: (Result<KeyInfo>) -> Unit
    ) {
        pluginScope.launchKeyOperation {
            try {
                val keyInfo = withContext(Dispatchers.IO) {
                    val keyStore = KeyStore.getInstance(Constants.KEYSTORE_PROVIDER).apply { load(null) }
                    val alias = Constants.biometricKeyAlias(keyAlias)
                    val entry = try {
                        keyStore.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
                    } catch (e: Exception) {
                        if (!isPermanentKeyFailure(e)) throw e
                        // An unreadable private key still occupies the alias.
                        // Preserve X-Wing intent even when the signer is gone.
                        return@withContext invalidKeyInfo(checkValidity, xWingKeyStore.exists(keyAlias))
                    }
                    val xWingKey = xWingKeyStore.load(keyAlias, entry?.certificate?.publicKey)
                    if (entry == null) {
                        return@withContext if (keyStore.containsAlias(alias)) {
                            invalidKeyInfo(checkValidity, xWing = false)
                        } else KeyInfo(exists = false)
                    }

                    val publicKey = entry.certificate.publicKey
                    val mode = keyManager.modeForAlias(keyAlias, publicKey.algorithm)

                    val described = describePublicKey(publicKey)

                    val isValid = if (checkValidity) {
                        // Only a permanent invalidation makes the probe report
                        // false. A busy or unavailable provider must be retried.
                        try {
                            probeKeyValidityAndRelease(entry.privateKey, jcaSignatureAlgorithmFor(described))
                            if (xWingKey != null) xWingKeyStore.probeAndRelease(xWingKey)
                            true
                        } catch (e: Exception) {
                            if (!isPermanentKeyFailure(e)) throw e
                            false
                        }
                    } else {
                        null
                    }

                    val formattedPublicKey = FormatUtils.formatOutput(publicKey.encoded, keyFormat)

                    val isHybridMode = xWingKey != null || mode == KeyMode.HYBRID_EC
                    val decryptingInfo = if (xWingKey != null) {
                        // A missing native engine cannot open new ciphertext.
                        // Keep the suite and the key's own validity intact.
                        if (XWingNative.isAvailable) {
                            FormatUtils.formatOutput(xWingKey.record.spki, keyFormat).value
                        } else null
                    } else if (isHybridMode) {
                        val pubBytes = fileIOHelper.readFileIfExists(Constants.ecPubFilename(keyAlias))
                        if (pubBytes != null) {
                            val decryptKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(pubBytes))
                            FormatUtils.formatOutput(decryptKey.encoded, keyFormat).value
                        } else null
                    } else null
                    // What the alias decrypts with: the ECIES key of hybrid
                    // mode, an RSA key created to, or the X-Wing key.
                    val decrypts = decryptingInfo != null ||
                        (described.algorithm == "RSA" && keyManager.decrypts(entry.privateKey))

                    // Null for unattested keys (a single self-signed keystore
                    // certificate). A chain encoding error cannot obscure
                    // the remaining key metadata.
                    val attestationChain = keyManager.attestationChainOf(entry.certificateChain)
                    val description = keyManager.describeKey(entry.privateKey)

                    KeyInfo(
                        exists = true,
                        isValid = isValid,
                        keyType = keyTypeOf(described),
                        isHybridMode = isHybridMode,
                        publicKey = formattedPublicKey.value,
                        decryptingPublicKey = decryptingInfo,
                        decryptionAlgorithm = when {
                            xWingKey != null -> DecryptionAlgorithm.X_WING
                            decrypts -> DecryptionAlgorithm.CLASSICAL
                            else -> null
                        },
                        attestationCertificateChain = attestationChain,
                        securityLevel = description.securityLevel,
                        requiresAuthentication = description.requiresAuthentication,
                        invalidatedByBiometricEnrollment = description.invalidatedByBiometricEnrollment,
                        allowsDeviceCredentials = description.allowsDeviceCredentials,
                        unlockedDeviceRequired = keyManager.requiresUnlock(keyAlias, entry)
                    )
                }
                callback(Result.success(keyInfo))
            } catch (e: CancellationException) {
                throw e
            } catch (e: InvalidXWingKey) {
                // The alias is occupied. Never publish the unverified record
                // or describe the remaining signer as a classical fallback.
                callback(Result.success(invalidKeyInfo(checkValidity, xWing = true)))
            } catch (_: Exception) {
                // KeyInfo has no error code. An unreadable store must not be
                // mistaken for permission to overwrite a key.
                callback(Result.failure(FlutterError("notAvailable", "Key metadata unavailable")))
            }
        }
    }

    private fun invalidKeyInfo(checkValidity: Boolean, xWing: Boolean) = KeyInfo(
        exists = true,
        isValid = if (checkValidity) false else null,
        isHybridMode = if (xWing) true else null,
        decryptionAlgorithm = if (xWing) DecryptionAlgorithm.X_WING else null
    )

    /**
     * Probes whether [privateKey] is still usable (i.e. not invalidated by new
     * biometric enrollment) and releases the KeyMint operation immediately.
     *
     * Signature.initSign begins a KeyMint operation. On StrongBox the slot pool
     * is tiny, and a probe operation left dangling until GC accumulates and
     * triggers TOO_MANY_OPERATIONS, which makes keystore2 prune in-flight
     * signing operations (surfacing as INVALID_OPERATION_HANDLE / pruned). We
     * therefore drive the probe to a terminal state right away so its slot is
     * freed now instead of at an indeterminate GC point.
     */
    private fun probeKeyValidityAndRelease(privateKey: PrivateKey, signatureAlgorithm: String) {
        val signature = Signature.getInstance(signatureAlgorithm)
        signature.initSign(privateKey)

        // initSign opened a KeyMint operation. Drive it to a terminal state so
        // the slot is released now rather than lingering until GC.
        try {
            signature.update(byteArrayOf(0))
            signature.sign()
        } catch (e: Exception) {
            if (isPermanentKeyFailure(e)) throw e
            // A user-authentication-bound key cannot be exercised without a
            // fresh prompt, so finish() fails here, but that failure still
            // finalizes (and frees) the operation. The key itself is valid: it
            // was not KeyPermanentlyInvalidated above.
        }
    }

    override fun simplePrompt(
        promptMessage: String,
        config: SimplePromptConfig?,
        callback: (Result<SimplePromptResult>) -> Unit
    ) {
        // Under the key lock like every other prompt (see KeyLifecycle), with
        // the activity read once the lock is held.
        pluginScope.launchKeyOperation {
            val act = activity
            if (act == null) {
                callback(
                    Result.success(
                        SimplePromptResult(
                            success = false,
                            error = "Foreground activity required",
                            code = BiometricError.PROMPT_ERROR
                        )
                    )
                )
                return@launchKeyOperation
            }
            try {
                val allowDeviceCredentials = config?.allowDeviceCredentials ?: false
                val biometricStrength = config?.biometricStrength ?: BiometricStrength.STRONG

                val authenticators = biometricPromptHelper.getAuthenticators(allowDeviceCredentials, biometricStrength)
                val canAuth = androidx.biometric.BiometricManager.from(act).canAuthenticate(authenticators)

                if (canAuth != androidx.biometric.BiometricManager.BIOMETRIC_SUCCESS) {
                    val (errorCode, errorMsg) = ErrorMapper.mapBiometricManagerError(canAuth, biometricStrength)
                    callback(Result.success(SimplePromptResult(success = false, error = errorMsg, code = errorCode)))
                    return@launchKeyOperation
                }

                val button = NegativeButton(config?.cancelButtonText, config?.fallbackButtonText, allowDeviceCredentials)

                val successOutcome = biometricPromptHelper.authenticate(
                    act, promptTitle(promptMessage), config?.subtitle, config?.description,
                    button, allowDeviceCredentials, cryptoObject = null,
                    authenticators = authenticators
                )

                callback(
                    Result.success(
                        SimplePromptResult(
                            success = true,
                            code = BiometricError.SUCCESS,
                            authenticationType = successOutcome.authenticationType
                        )
                    )
                )

            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                val errorCode = ErrorMapper.mapToBiometricError(e)
                callback(
                    Result.success(
                        SimplePromptResult(
                            success = false,
                            error = ErrorMapper.safeErrorMessage(e),
                            code = errorCode
                        )
                    )
                )
            }
        }
    }

    override fun isDeviceLockSet(callback: (Result<Boolean>) -> Unit) = callback(Result.success(isDeviceSecure()))

    /** Whether the device has a PIN, pattern or password. */
    private fun isDeviceSecure(): Boolean = try {
        val keyguardManager =
            appContext.getSystemService(android.content.Context.KEYGUARD_SERVICE) as? android.app.KeyguardManager
        keyguardManager?.isDeviceSecure ?: false
    } catch (_: Exception) {
        false
    }

    override fun supportedKeyTypes(typesToCheck: List<KeyType>?, callback: (Result<List<KeyType>>) -> Unit) {
        pluginScope.launch {
            val supported = withContext(Dispatchers.IO) {
                (typesToCheck ?: KeyType.values().toList()).distinct().filter { type ->
                    runCatching { keyManager.isKeyTypeSupported(type) }.getOrDefault(false)
                }
            }
            callback(Result.success(supported))
        }
    }

    /** What `createKeys` reports when nothing in its preference lists can be created here. */
    private fun unsupportedRequestMessage(
        keyTypes: List<KeyType>,
        decryptionAlgorithms: List<DecryptionAlgorithm>
    ): String {
        val types = keyTypes.joinToString { it.name }
        return if (decryptionAlgorithms.isEmpty()) {
            "None of the requested key types ($types) is supported on this device"
        } else {
            "No requested key type ($types) is supported on this device together with a requested " +
                "decryption algorithm (${decryptionAlgorithms.joinToString { it.name }})"
        }
    }

    private fun buildKeyResponse(
        publicKey: PublicKey,
        format: KeyFormat,
        decryptingKey: PublicKey? = null,
        // Whether the signing key itself decrypts (an RSA key created to).
        decrypts: Boolean = false,
        authenticationType: AuthenticationType? = null,
        attestationCertificateChain: List<ByteArray>? = null,
        attestationFailure: KeyAttestationException? = null,
        securityLevel: KeySecurityLevel? = null
    ): KeyCreationResult {
        val formatted = FormatUtils.formatOutput(publicKey.encoded, format)
        val decryptingFormatted = decryptingKey?.let { FormatUtils.formatOutput(it.encoded, format) }

        return KeyCreationResult(
            publicKey = formatted.value,
            publicKeyBytes = publicKey.encoded,
            code = BiometricError.SUCCESS,
            keyType = keyTypeOf(publicKey),
            decryptingPublicKey = decryptingFormatted?.value,
            // The ECIES key of hybrid mode, or the RSA key itself. An X-Wing
            // key is added by createSigningKeys.
            decryptionAlgorithm = if (decryptingKey != null || decrypts) DecryptionAlgorithm.CLASSICAL else null,
            isHybridMode = decryptingKey != null,
            authenticationType = authenticationType,
            attestationCertificateChain = attestationCertificateChain,
            attestationErrorCode = attestationFailure?.errorCode,
            attestationError = attestationFailure?.message,
            securityLevel = securityLevel
        )
    }

    private fun buildSignatureResponse(
        signatureBytes: ByteArray,
        publicKey: PublicKey,
        format: SignatureFormat,
        keyFormat: KeyFormat,
        authenticationType: AuthenticationType
    ): SignatureResult {
        val sigString = when (format) {
            SignatureFormat.BASE64, SignatureFormat.RAW -> android.util.Base64.encodeToString(
                signatureBytes,
                android.util.Base64.NO_WRAP
            )

            SignatureFormat.HEX -> FormatUtils.bytesToHex(signatureBytes)
        }

        val pubFormatted = FormatUtils.formatOutput(publicKey.encoded, keyFormat)

        return SignatureResult(
            signature = sigString,
            signatureBytes = signatureBytes,
            publicKey = pubFormatted.value,
            code = BiometricError.SUCCESS,
            keyType = keyTypeOf(publicKey),
            authenticationType = authenticationType
        )
    }

    override fun decryptBytes(
        payload: ByteArray,
        keyAlias: String?,
        config: DecryptConfig?,
        promptMessage: String?,
        callback: (Result<DecryptResult>) -> Unit
    ) {
        if (payload.isEmpty()) {
            callback(Result.success(DecryptResult(code = BiometricError.INVALID_INPUT, error = "Payload is required")))
            return
        }
        if (payload.size > Constants.MAX_PAYLOAD_BYTES) {
            callback(
                Result.success(
                    DecryptResult(
                        code = BiometricError.INVALID_INPUT,
                        error = "Payload exceeds maximum supported size"
                    )
                )
            )
            return
        }
        decryptPayload(payload, keyAlias, config, promptMessage, asText = false, callback)
    }

    override fun supportedDecryptionAlgorithms(
        algorithmsToCheck: List<DecryptionAlgorithm>?,
        callback: (Result<List<DecryptionAlgorithm>>) -> Unit
    ) {
        pluginScope.launch {
            val supported = try {
                (algorithmsToCheck ?: DecryptionAlgorithm.values().toList()).distinct().filter {
                    when (it) {
                        // RSA keys decrypt in the keystore, P-256 keys through
                        // hybrid mode: every device this plugin runs on can do
                        // both.
                        DecryptionAlgorithm.CLASSICAL -> true
                        DecryptionAlgorithm.X_WING -> runCatching { isXWingSupported() }.getOrDefault(false)
                    }
                }
            } catch (_: Exception) {
                emptyList()
            }
            callback(Result.success(supported))
        }
    }

    /**
     * Whether this build can create and use X-Wing decryption keys: its
     * native library is in the app, loads, and passes its self-test.
     */
    private suspend fun isXWingSupported(): Boolean =
        withContext(Dispatchers.IO) { XWingNative.isAvailable }

    /**
     * Decrypts an HPKE [payload] with the X-Wing key stored for [keyAlias].
     *
     * The shape matches the classical paths in [decryptPayload]: malformed
     * input is rejected before any prompt, a key without an authentication
     * requirement decrypts with no prompt and no activity, and any other key
     * shows one prompt, whose CryptoObject is the cipher that unseals the
     * key's seed. Failures are thrown for the caller to map, except the ones
     * that have a better answer than the mapping would give.
     */
    private suspend fun decryptWithXWingKey(
        stored: StoredXWingKey,
        payload: ByteArray,
        config: DecryptConfig?,
        info: ByteArray,
        promptMessage: String?,
        asText: Boolean,
        callback: (Result<DecryptResult>) -> Unit
    ) {
        // Before any prompt: a key this build can't use (the app dropped the
        // native library since creating it) shouldn't ask for a fingerprint
        // first.
        if (!isXWingSupported()) {
            callback(Result.success(DecryptResult(code = BiometricError.NOT_SUPPORTED, error = X_WING_UNSUPPORTED_MESSAGE)))
            return
        }

        requireXWingPayload(payload)
        val plaintext: ByteArray
        val authenticationType: AuthenticationType
        if (!withContext(Dispatchers.IO) { xWingKeyStore.isUserAuthenticationRequired(stored.wrapKey) }) {
            plaintext = withContext(Dispatchers.IO) {
                xWingKeyStore.open(stored, xWingKeyStore.prepareUnseal(stored), payload, info)
            }
            authenticationType = AuthenticationType.UNKNOWN
        } else {
            val act = activity
            if (act == null) {
                callback(Result.success(DecryptResult(code = BiometricError.UNKNOWN, error = "Foreground activity required")))
                return
            }
            val allowDeviceCredentials = config?.allowDeviceCredentials ?: false
            val unsealCipher = withContext(Dispatchers.IO) { xWingKeyStore.prepareUnseal(stored) }

            biometricPromptHelper.checkBiometricAvailability(act, allowDeviceCredentials)

            val outcome = biometricPromptHelper.authenticate(
                act, promptTitle(promptMessage), config?.promptSubtitle, config?.promptDescription,
                NegativeButton(config?.cancelButtonText, config?.fallbackButtonText, allowDeviceCredentials), allowDeviceCredentials,
                BiometricPrompt.CryptoObject(unsealCipher)
            )
            plaintext = withContext(Dispatchers.IO) {
                val authenticatedCipher = outcome.cryptoObject?.cipher
                    ?: throw SecurityException("Authentication failed - no cipher returned")
                xWingKeyStore.open(stored, authenticatedCipher, payload, info)
            }
            authenticationType = outcome.authenticationType
        }

        if (!asText) {
            callback(
                Result.success(
                    DecryptResult(
                        decryptedBytes = plaintext,
                        code = BiometricError.SUCCESS,
                        authenticationType = authenticationType
                    )
                )
            )
            return
        }
        // `decrypt` returns text. Unlike the classical paths, which have
        // always replaced what isn't UTF-8, this one says so: the caller
        // wants decryptBytes.
        val text = try {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                .decode(java.nio.ByteBuffer.wrap(plaintext))
                .toString()
        } catch (e: java.nio.charset.CharacterCodingException) {
            null
        } finally {
            plaintext.fill(0)
        }
        callback(
            Result.success(
                if (text == null) {
                    DecryptResult(
                        code = BiometricError.INVALID_INPUT,
                        error = "The decrypted data is not UTF-8 text: use decryptBytes"
                    )
                } else {
                    DecryptResult(
                        decryptedData = text,
                        code = BiometricError.SUCCESS,
                        authenticationType = authenticationType
                    )
                }
            )
        )
    }

    /**
     * Hands a decrypted [plaintext] to the caller: as a string for `decrypt`,
     * which has always decoded it as UTF-8, or as the bytes themselves for
     * `decryptBytes`.
     *
     * For `decrypt` the array was only ever a step on the way to the string,
     * so it is cleared here. For `decryptBytes` it is the result, and the
     * caller's to clear.
     */
    private fun deliverDecrypted(
        plaintext: ByteArray,
        asText: Boolean,
        authenticationType: AuthenticationType,
        callback: (Result<DecryptResult>) -> Unit
    ) {
        val result = if (asText) {
            try {
                DecryptResult(
                    decryptedData = String(plaintext, Charsets.UTF_8),
                    code = BiometricError.SUCCESS,
                    authenticationType = authenticationType
                )
            } finally {
                plaintext.fill(0)
            }
        } else {
            DecryptResult(
                decryptedBytes = plaintext,
                code = BiometricError.SUCCESS,
                authenticationType = authenticationType
            )
        }
        callback(Result.success(result))
    }
}

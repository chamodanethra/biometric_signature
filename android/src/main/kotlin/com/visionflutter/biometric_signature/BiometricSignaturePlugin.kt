package com.visionflutter.biometric_signature

import android.content.Context
import android.os.Build
import android.security.keystore.KeyPermanentlyInvalidatedException
import androidx.biometric.BiometricPrompt
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import kotlinx.coroutines.*
import java.security.*
import kotlin.coroutines.cancellation.CancellationException
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher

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
        val act = activity
        if (act == null) {
            callback(
                Result.success(
                    BiometricAvailability(
                        canAuthenticate = false,
                        hasEnrolledBiometrics = false,
                        availableBiometrics = emptyList(),
                        reason = "NO_ACTIVITY"
                    )
                )
            )
            return
        }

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

        val biometricTypes = biometricPromptHelper.detectBiometricTypes(authenticators)
        val reason = if (!canAuthenticate) ErrorMapper.biometricErrorName(canAuth) else null

        callback(
            Result.success(
                BiometricAvailability(
                    canAuthenticate = canAuthenticate,
                    hasEnrolledBiometrics = hasEnrolledBiometrics,
                    availableBiometrics = biometricTypes,
                    reason = reason
                )
            )
        )
    }

    override fun createKeys(
        keyAlias: String?,
        config: CreateKeysConfig?,
        keyFormat: KeyFormat,
        promptMessage: String?,
        callback: (Result<KeyCreationResult>) -> Unit
    ) {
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
            return
        }

        pluginScope.launch {
            try {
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
                                    error = "A key with alias '${keyAlias ?: "default"}' already exists"
                                )
                            )
                        )
                        return@launch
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
                        return@launch
                    }
                    // Modes that fall back are handled by KeyManager after the
                    // prompt, like any other attestation failure.
                    val unsupported = attestationRequiresApi24Failure()
                    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N &&
                        !attestationMode.allowsFallback(unsupported)
                    ) {
                        callback(
                            Result.success(
                                KeyCreationResult(code = unsupported.errorCode, error = unsupported.message)
                            )
                        )
                        return@launch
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
                    return@launch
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
                    return@launch
                }
                val algorithmSpec = keyAlgorithmSpecFor(selection.keyType)
                // An X-Wing decryption key is a second key next to the signing
                // key, which is created by the paths below as for any other
                // request. The X-Wing key follows when they report success,
                // before the caller hears about either.
                val xWing = selection.decryptionAlgorithm == DecryptionAlgorithm.X_WING
                @Suppress("NAME_SHADOWING")
                val callback = if (xWing) withXWingKey(callback, keyAlias, config, keyFormat) else callback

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

                val prompt = promptMessage ?: "Authenticate to create keys"
                val promptSubtitle = config?.promptSubtitle
                val promptDescription = config?.promptDescription
                val cancelButtonText = config?.cancelButtonText ?: "Cancel"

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
                        enforceBiometric,
                        prompt,
                        promptSubtitle,
                        promptDescription,
                        cancelButtonText,
                        requireAuthentication,
                        attestationChallenge,
                        attestationMode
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
                        enforceBiometric,
                        keyFormat,
                        prompt,
                        promptSubtitle,
                        promptDescription,
                        cancelButtonText,
                        requireAuthentication,
                        attestationChallenge,
                        attestationMode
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
                callback(
                    Result.success(
                        KeyCreationResult(
                            code = e.errorCode,
                            error = e.message
                        )
                    )
                )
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

    /** Creates a single keystore signing key (every mode but hybrid EC). */
    private suspend fun createSigningKeys(
        activity: FlutterFragmentActivity,
        algorithmSpec: KeyAlgorithmSpec,
        keyAlias: String?,
        callback: (Result<KeyCreationResult>) -> Unit,
        useDeviceCredentials: Boolean,
        invalidateOnEnrollment: Boolean,
        enableDecryption: Boolean,
        enforceBiometric: Boolean,
        keyFormat: KeyFormat,
        promptMessage: String,
        promptSubtitle: String?,
        promptDescription: String?,
        cancelButtonText: String,
        requireAuthentication: Boolean,
        attestationChallenge: ByteArray?,
        attestationMode: AttestationMode
    ) {
        var authType: AuthenticationType? = null
        if (enforceBiometric) {
            biometricPromptHelper.checkBiometricAvailability(activity, useDeviceCredentials)
            val outcome = biometricPromptHelper.authenticate(
                activity, promptMessage, promptSubtitle, promptDescription, cancelButtonText,
                useDeviceCredentials, null
            )
            authType = outcome.authenticationType
        }

        val generated = withContext(Dispatchers.IO) {
            keyManager.deleteKeysForAlias(keyAlias)
            keyManager.generateSigningKeyInKeyStore(
                algorithmSpec,
                keyAlias,
                useDeviceCredentials,
                invalidateOnEnrollment,
                enableDecryption,
                requireAuthentication,
                attestationChallenge,
                attestationMode
            )
        }

        val securityLevel = withContext(Dispatchers.IO) {
            keyManager.describeKey(generated.keyPair.private).securityLevel
        }

        val response = buildKeyResponse(
            generated.keyPair.public,
            keyFormat,
            decrypts = enableDecryption && algorithmSpec.isRsa,
            authenticationType = authType,
            attestationCertificateChain = generated.attestationCertChain,
            attestationFailure = generated.attestationFailure,
            securityLevel = securityLevel
        )
        callback(Result.success(response))
    }

    private suspend fun createHybridEcKeys(
        activity: FlutterFragmentActivity,
        algorithmSpec: KeyAlgorithmSpec,
        keyAlias: String?,
        callback: (Result<KeyCreationResult>) -> Unit,
        useDeviceCredentials: Boolean,
        invalidateOnEnrollment: Boolean,
        keyFormat: KeyFormat,
        enforceBiometric: Boolean,
        promptMessage: String,
        promptSubtitle: String?,
        promptDescription: String?,
        cancelButtonText: String,
        requireAuthentication: Boolean,
        attestationChallenge: ByteArray?,
        attestationMode: AttestationMode
    ) {
        if (enforceBiometric) {
            biometricPromptHelper.checkBiometricAvailability(activity, useDeviceCredentials)
            biometricPromptHelper.authenticate(
                activity, promptMessage, promptSubtitle, promptDescription, cancelButtonText,
                useDeviceCredentials, null
            )
        }

        // Key generation sits inside the try so a generateMasterKey failure, or a
        // cancellation withContext throws after its block created both keys, is
        // cleaned up too instead of leaving a signing-only EC key under the alias.
        // Cancellation can also stop the block before it runs, leaving the existing
        // key untouched, so the cancellation cleanup is skipped in that case.
        var keyGenerationStarted = false
        try {
            // Only the keystore EC signing key can carry an attestation chain;
            // the software decryption key generated below cannot be attested.
            val signingKey = withContext(Dispatchers.IO) {
                keyGenerationStarted = true
                keyManager.deleteKeysForAlias(keyAlias)
                val generated = keyManager.generateSigningKeyInKeyStore(
                    algorithmSpec,
                    keyAlias,
                    useDeviceCredentials,
                    invalidateOnEnrollment,
                    enableDecryption = false,
                    requireAuthentication,
                    attestationChallenge,
                    attestationMode
                )
                keyManager.generateMasterKey(keyAlias, useDeviceCredentials, invalidateOnEnrollment, requireAuthentication)
                generated
            }

            val cipherForWrap = withContext(Dispatchers.IO) { cryptoOperations.getCipherForEncryption(keyAlias) }

            val authenticatedCipher: Cipher
            val wrapAuthType: AuthenticationType
            if (requireAuthentication) {
                biometricPromptHelper.checkBiometricAvailability(activity, useDeviceCredentials)
                val wrapSuccess = biometricPromptHelper.authenticate(
                    activity, promptMessage, promptSubtitle, promptDescription, cancelButtonText,
                    useDeviceCredentials, BiometricPrompt.CryptoObject(cipherForWrap)
                )
                authenticatedCipher = wrapSuccess.cryptoObject?.cipher
                    ?: throw SecurityException("Authentication failed - no cipher returned")
                wrapAuthType = wrapSuccess.authenticationType
            } else {
                // No user authentication required: the master key is usable without
                // a BiometricPrompt, so seal the decryption key directly.
                authenticatedCipher = cipherForWrap
                wrapAuthType = AuthenticationType.UNKNOWN
            }

            val (wrappedBlob, publicKeyBytes) = withContext(Dispatchers.IO) {
                cryptoOperations.generateAndSealDecryptionEcKeyLocal(authenticatedCipher)
            }

            fileIOHelper.writeFileAtomic(Constants.ecWrappedFilename(keyAlias), wrappedBlob)
            fileIOHelper.writeFileAtomic(Constants.ecPubFilename(keyAlias), publicKeyBytes)

            val decryptingPublicKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(publicKeyBytes))
            val securityLevel = withContext(Dispatchers.IO) {
                keyManager.describeKey(signingKey.keyPair.private).securityLevel
            }

            val response = buildKeyResponse(
                publicKey = signingKey.keyPair.public,
                format = keyFormat,
                decryptingKey = decryptingPublicKey,
                authenticationType = wrapAuthType,
                attestationCertificateChain = signingKey.attestationCertChain,
                attestationFailure = signingKey.attestationFailure,
                securityLevel = securityLevel
            )

            callback(Result.success(response))
        } catch (e: CancellationException) {
            if (keyGenerationStarted) {
                withContext(NonCancellable) { keyManager.deleteKeysForAlias(keyAlias) }
            }
            throw e
        } catch (e: Exception) {
            withContext(Dispatchers.IO) { keyManager.deleteKeysForAlias(keyAlias) }
            throw e
        }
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
        createSignatureInternal(
            payload.toByteArray(Charsets.UTF_8),
            keyAlias,
            config,
            signatureFormat,
            keyFormat,
            promptMessage,
            callback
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
        createSignatureInternal(payload, keyAlias, config, signatureFormat, keyFormat, promptMessage, callback)
    }

    private fun createSignatureInternal(
        payloadBytes: ByteArray,
        keyAlias: String?,
        config: CreateSignatureConfig?,
        signatureFormat: SignatureFormat,
        keyFormat: KeyFormat,
        promptMessage: String?,
        callback: (Result<SignatureResult>) -> Unit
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

        pluginScope.launch {
            try {
                keyManager.inferKeyModeFromKeystore(keyAlias) ?: throw KeyNotFoundException("Signing key not found")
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
                    return@launch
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
                    return@launch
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
                            act, promptMessage ?: "Authenticate", config?.promptSubtitle, config?.promptDescription,
                            config?.cancelButtonText ?: "Cancel", allowDeviceCredentials, cryptoObject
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

        pluginScope.launch {
            try {
                // An alias with an X-Wing key decrypts with it and with
                // nothing else, whatever its signing key could do.
                val xWingRecord = withContext(Dispatchers.IO) { xWingKeyStore.load(keyAlias) }
                if (xWingRecord != null) {
                    decryptWithXWingKey(xWingRecord, encryptedBytes, keyAlias, config, info, promptMessage, asText, callback)
                    return@launch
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
                    return@launch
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
                    return@launch
                }

                // Non-interactive key: decrypt directly without a BiometricPrompt.
                if (!keyManager.isUserAuthenticationRequired(keyAlias)) {
                    val data = withContext(Dispatchers.IO) {
                        when (mode) {
                            KeyMode.RSA -> {
                                val keyStore = KeyStore.getInstance(Constants.KEYSTORE_PROVIDER).apply { load(null) }
                                val alias = Constants.biometricKeyAlias(keyAlias)
                                val entry = keyStore.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
                                    ?: throw KeyNotFoundException("RSA key not found")
                                // Same parameters as the prompted path (decryptRsa).
                                val cipher = openRsaDecryptCipher(entry.privateKey)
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
                    return@launch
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
                    return@launch
                }

                val allowDeviceCredentials = config?.allowDeviceCredentials ?: false
                val prompt = promptMessage ?: "Authenticate"
                val subtitle = config?.promptSubtitle
                val description = config?.promptDescription
                val cancel = config?.cancelButtonText ?: "Cancel"

                val success = when (mode) {
                    KeyMode.RSA -> decryptRsa(
                        act,
                        keyAlias,
                        encryptedBytes,
                        prompt,
                        subtitle,
                        description,
                        cancel,
                        allowDeviceCredentials
                    )

                    KeyMode.HYBRID_EC -> decryptHybridEc(
                        act,
                        keyAlias,
                        encryptedBytes,
                        prompt,
                        subtitle,
                        description,
                        cancel,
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
        cancel: String,
        allowDeviceCredentials: Boolean
    ): DecryptSuccess {
        val cipher = withContext(Dispatchers.IO) {
            val keyStore = KeyStore.getInstance(Constants.KEYSTORE_PROVIDER).apply { load(null) }
            val alias = Constants.biometricKeyAlias(keyAlias)
            val entry = keyStore.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
                ?: throw KeyNotFoundException("RSA key not found")
            openRsaDecryptCipher(entry.privateKey)
        }

        biometricPromptHelper.checkBiometricAvailability(activity, allowDeviceCredentials)

        val successOutcome = biometricPromptHelper.authenticate(
            activity, prompt, subtitle, description, cancel, allowDeviceCredentials,
            BiometricPrompt.CryptoObject(cipher)
        )

        val decrypted = withContext(Dispatchers.IO) {
            val authenticatedCipher = successOutcome.cryptoObject?.cipher
                ?: throw SecurityException("Authentication failed - no cipher returned")
            authenticatedCipher.doFinal(encryptedBytes)
        }

        return DecryptSuccess(decrypted, successOutcome.authenticationType)
    }

    /**
     * Opens the cipher used to decrypt an RSA payload, preferring OAEP with both digests pinned.
     *
     * `Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")` names only the main digest;
     * AndroidKeyStore then picks the MGF1 digest itself and has always chosen SHA-1. Relying on
     * that undocumented default means a future platform change could make already-encrypted data
     * undecryptable, so the primary path states both digests explicitly via
     * [Constants.RSA_OAEP_SHA256_MGF1_SHA1]. SHA-1 reproduces the parameters every existing
     * ciphertext was built with, so pinning is behaviour-preserving.
     *
     * Two fallbacks stay in place so no key that decrypts today stops decrypting:
     * a provider that rejects the explicit spec still gets the previous unparameterised OAEP
     * call, and keys created before v11.0.0 — which only authorise PKCS#1 v1.5 — still reach
     * that transformation.
     */
    private fun openRsaDecryptCipher(privateKey: PrivateKey): Cipher =
        try {
            Cipher.getInstance(Constants.RSA_OAEP_TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, privateKey, Constants.RSA_OAEP_SHA256_MGF1_SHA1)
            }
        } catch (_: GeneralSecurityException) {
            try {
                Cipher.getInstance(Constants.RSA_OAEP_SHA256_TRANSFORMATION).apply {
                    init(Cipher.DECRYPT_MODE, privateKey)
                }
            } catch (_: GeneralSecurityException) {
                Cipher.getInstance(Constants.RSA_PKCS1_TRANSFORMATION).apply {
                    init(Cipher.DECRYPT_MODE, privateKey)
                }
            }
        }

    private suspend fun decryptHybridEc(
        activity: FlutterFragmentActivity,
        keyAlias: String?,
        encryptedBytes: ByteArray,
        prompt: String,
        subtitle: String?,
        description: String?,
        cancel: String,
        allowDeviceCredentials: Boolean
    ): DecryptSuccess {
        val cipher = withContext(Dispatchers.IO) { cryptoOperations.getCipherForDecryption(keyAlias) }
            ?: throw KeyNotFoundException("Decryption keys not found")
        // Reject input that can't be an ECIES payload before prompting for it.
        cryptoOperations.requireEciesPayload(encryptedBytes)

        biometricPromptHelper.checkBiometricAvailability(activity, allowDeviceCredentials)

        val successOutcome = biometricPromptHelper.authenticate(
            activity, prompt, subtitle, description, cancel, allowDeviceCredentials,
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
        pluginScope.launch {
            withContext(Dispatchers.IO) { keyManager.deleteKeysForAlias(keyAlias) }
            callback(Result.success(true))
        }
    }

    override fun deleteAllKeys(callback: (Result<Boolean>) -> Unit) {
        pluginScope.launch {
            withContext(Dispatchers.IO) { keyManager.deleteAllKeys() }
            callback(Result.success(true))
        }
    }

    override fun listKeyAliases(callback: (Result<List<String?>>) -> Unit) {
        pluginScope.launch {
            val aliases = try {
                withContext(Dispatchers.IO) { keyManager.listUserAliases() }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                emptyList()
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
        pluginScope.launch {
            try {
                val keyInfo = withContext(Dispatchers.IO) {
                    val keyStore = KeyStore.getInstance(Constants.KEYSTORE_PROVIDER).apply { load(null) }
                    val alias = Constants.biometricKeyAlias(keyAlias)
                    if (!keyStore.containsAlias(alias)) {
                        return@withContext KeyInfo(exists = false)
                    }

                    val entry = keyStore.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
                        ?: return@withContext KeyInfo(exists = false)

                    val publicKey = entry.certificate.publicKey
                    val mode = keyManager.inferKeyModeFromKeystore(keyAlias)

                    val described = describePublicKey(publicKey)

                    val isValid = if (checkValidity) {
                        probeKeyValidityAndRelease(entry.privateKey, jcaSignatureAlgorithmFor(described))
                    } else {
                        null
                    }

                    val formattedPublicKey = FormatUtils.formatOutput(publicKey.encoded, keyFormat)

                    val isHybridMode = mode == KeyMode.HYBRID_EC
                    val decryptingInfo = if (isHybridMode) {
                        val pubBytes = fileIOHelper.readFileIfExists(Constants.ecPubFilename(keyAlias))
                        if (pubBytes != null) {
                            val decryptKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(pubBytes))
                            FormatUtils.formatOutput(decryptKey.encoded, keyFormat).value
                        } else null
                    } else null
                    // What the alias decrypts with: the ECIES key of hybrid
                    // mode, or an RSA key created to. (An X-Wing key is
                    // added by withXWingKeyInfo.)
                    val decrypts = decryptingInfo != null ||
                        (described.algorithm == "RSA" && keyManager.decrypts(entry.privateKey))

                    // Null for unattested keys (a single self-signed keystore
                    // certificate). attestationChainOf never throws, so a chain
                    // encoding failure can't collapse the whole result into the
                    // catch below (exists = false). Neither does describeKey.
                    val attestationChain = keyManager.attestationChainOf(entry.certificateChain)
                    val description = keyManager.describeKey(entry.privateKey)

                    KeyInfo(
                        exists = true,
                        isValid = isValid,
                        keyType = keyTypeOf(described),
                        isHybridMode = isHybridMode,
                        publicKey = formattedPublicKey.value,
                        decryptingPublicKey = decryptingInfo,
                        decryptionAlgorithm = if (decrypts) DecryptionAlgorithm.CLASSICAL else null,
                        attestationCertificateChain = attestationChain,
                        securityLevel = description.securityLevel,
                        requiresAuthentication = description.requiresAuthentication,
                        invalidatedByBiometricEnrollment = description.invalidatedByBiometricEnrollment,
                        allowsDeviceCredentials = description.allowsDeviceCredentials
                    )
                }
                callback(Result.success(withContext(Dispatchers.IO) { withXWingKeyInfo(keyInfo, keyAlias, checkValidity, keyFormat) }))
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                callback(Result.success(KeyInfo(exists = false)))
            }
        }
    }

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
    private fun probeKeyValidityAndRelease(privateKey: PrivateKey, signatureAlgorithm: String): Boolean {
        val signature = try {
            Signature.getInstance(signatureAlgorithm)
        } catch (e: Exception) {
            return false
        }
        try {
            signature.initSign(privateKey)
        } catch (e: KeyPermanentlyInvalidatedException) {
            // The key was invalidated (e.g. by new biometric enrollment).
            return false
        } catch (e: Exception) {
            // Could not even begin the operation: treat as not usable, matching
            // the previous behaviour.
            return false
        }

        // initSign opened a KeyMint operation. Drive it to a terminal state so
        // the slot is released now rather than lingering until GC.
        try {
            signature.update(byteArrayOf(0))
            signature.sign()
        } catch (_: Exception) {
            // A user-authentication-bound key cannot be exercised without a
            // fresh prompt, so finish() fails here, but that failure still
            // finalizes (and frees) the operation. The key itself is valid: it
            // was not KeyPermanentlyInvalidated above.
        }
        return true
    }

    override fun simplePrompt(
        promptMessage: String,
        config: SimplePromptConfig?,
        callback: (Result<SimplePromptResult>) -> Unit
    ) {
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
            return
        }

        pluginScope.launch {
            try {
                val allowDeviceCredentials = config?.allowDeviceCredentials ?: false
                val biometricStrength = config?.biometricStrength ?: BiometricStrength.STRONG

                val authenticators = biometricPromptHelper.getAuthenticators(allowDeviceCredentials, biometricStrength)
                val canAuth = androidx.biometric.BiometricManager.from(act).canAuthenticate(authenticators)

                if (canAuth != androidx.biometric.BiometricManager.BIOMETRIC_SUCCESS) {
                    val (errorCode, errorMsg) = ErrorMapper.mapBiometricManagerError(canAuth, biometricStrength)
                    callback(Result.success(SimplePromptResult(success = false, error = errorMsg, code = errorCode)))
                    return@launch
                }

                val cancelText = config?.cancelButtonText ?: "Cancel"

                val successOutcome = biometricPromptHelper.authenticate(
                    act, promptMessage, config?.subtitle, config?.description,
                    cancelText, allowDeviceCredentials, null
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

    override fun isDeviceLockSet(callback: (Result<Boolean>) -> Unit) {
        val keyguardManager =
            appContext.getSystemService(android.content.Context.KEYGUARD_SERVICE) as android.app.KeyguardManager
        callback(Result.success(keyguardManager.isDeviceSecure))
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
            // key is added by withXWingKey.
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
        decryptPayload(payload, keyAlias, config, promptMessage, asText = false, callback)
    }

    override fun supportedDecryptionAlgorithms(
        algorithmsToCheck: List<DecryptionAlgorithm>?,
        callback: (Result<List<DecryptionAlgorithm>>) -> Unit
    ) {
        pluginScope.launch {
            val supported = (algorithmsToCheck ?: DecryptionAlgorithm.values().toList()).distinct().filter {
                when (it) {
                    // RSA keys decrypt in the keystore, P-256 keys through
                    // hybrid mode: every device this plugin runs on can do
                    // both.
                    DecryptionAlgorithm.CLASSICAL -> true
                    DecryptionAlgorithm.X_WING -> isXWingSupported()
                }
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
     * Wraps `createKeys`' [callback] so that a signing key that was just
     * created gets its X-Wing decryption key before the caller hears about
     * it. Anything but a success passes through untouched.
     *
     * Creating the X-Wing key needs no prompt (see [XWingKeyStore.create]).
     * If it fails, the signing key is deleted again: the caller asked for an
     * alias that decrypts, and a signing-only key in its place would look
     * like one that merely lost its decryption key.
     */
    private fun withXWingKey(
        callback: (Result<KeyCreationResult>) -> Unit,
        keyAlias: String?,
        config: CreateKeysConfig?,
        keyFormat: KeyFormat
    ): (Result<KeyCreationResult>) -> Unit = { result ->
        val created = result.getOrNull()
        if (created == null || created.code != BiometricError.SUCCESS) {
            callback(result)
        } else {
            pluginScope.launch {
                // The same defaults createKeys applies to the signing key.
                val requireAuthentication = config?.requireAuthentication ?: true
                val response = try {
                    val record = withContext(Dispatchers.IO) {
                        xWingKeyStore.create(
                            keyAlias,
                            useDeviceCredentials = config?.useDeviceCredentials ?: false,
                            invalidateOnEnrollment = config?.setInvalidatedByBiometricEnrollment ?: true,
                            requireAuthentication = requireAuthentication
                        )
                    }
                    created.copy(
                        decryptingPublicKey = FormatUtils.formatOutput(record.spki, keyFormat).value,
                        decryptionAlgorithm = DecryptionAlgorithm.X_WING,
                        isHybridMode = true
                    )
                } catch (e: CancellationException) {
                    withContext(NonCancellable) { keyManager.deleteKeysForAlias(keyAlias) }
                    throw e
                } catch (e: Exception) {
                    withContext(Dispatchers.IO) { keyManager.deleteKeysForAlias(keyAlias) }
                    KeyCreationResult(
                        code = if (e is XWingUnavailableException) BiometricError.NOT_SUPPORTED else ErrorMapper.mapToBiometricError(e),
                        error = if (e is XWingUnavailableException) e.message else ErrorMapper.safeErrorMessage(e)
                    )
                }
                callback(Result.success(response))
            }
        }
    }

    /**
     * Adds [keyAlias]'s X-Wing decryption key, if it has one, to [info].
     * Reads only what is stored in the clear, so it never prompts, and never
     * throws: `getKeyInfo` turns any exception into "no key".
     */
    private fun withXWingKeyInfo(info: KeyInfo, keyAlias: String?, checkValidity: Boolean, keyFormat: KeyFormat): KeyInfo =
        try {
            val record = if (info.exists == true) xWingKeyStore.load(keyAlias) else null
            if (record == null) {
                info
            } else {
                info.copy(
                    isHybridMode = true,
                    decryptingPublicKey = FormatUtils.formatOutput(record.spki, keyFormat).value,
                    decryptionAlgorithm = DecryptionAlgorithm.X_WING,
                    // Valid means both keys are: the alias signs and decrypts.
                    isValid = if (checkValidity) {
                        info.isValid != false && xWingKeyStore.isUsable(keyAlias, record)
                    } else {
                        info.isValid
                    }
                )
            }
        } catch (e: Exception) {
            info
        }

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
        record: XWingRecord,
        payload: ByteArray,
        keyAlias: String?,
        config: DecryptConfig?,
        info: ByteArray,
        promptMessage: String?,
        asText: Boolean,
        callback: (Result<DecryptResult>) -> Unit
    ) {
        requireXWingPayload(payload)
        // Before any prompt: a key this build can't use (the app dropped the
        // native library since creating it) shouldn't ask for a fingerprint
        // first.
        if (!isXWingSupported()) {
            callback(Result.success(DecryptResult(code = BiometricError.NOT_SUPPORTED, error = X_WING_UNSUPPORTED_MESSAGE)))
            return
        }

        val plaintext: ByteArray
        val authenticationType: AuthenticationType
        if (!withContext(Dispatchers.IO) { xWingKeyStore.isUserAuthenticationRequired(keyAlias) }) {
            plaintext = withContext(Dispatchers.IO) {
                xWingKeyStore.open(record, xWingKeyStore.prepareUnseal(keyAlias, record), payload, info)
            }
            authenticationType = AuthenticationType.UNKNOWN
        } else {
            val act = activity
            if (act == null) {
                callback(Result.success(DecryptResult(code = BiometricError.UNKNOWN, error = "Foreground activity required")))
                return
            }
            val allowDeviceCredentials = config?.allowDeviceCredentials ?: false
            val unsealCipher = withContext(Dispatchers.IO) { xWingKeyStore.prepareUnseal(keyAlias, record) }

            biometricPromptHelper.checkBiometricAvailability(act, allowDeviceCredentials)

            val outcome = biometricPromptHelper.authenticate(
                act, promptMessage ?: "Authenticate", config?.promptSubtitle, config?.promptDescription,
                config?.cancelButtonText ?: "Cancel", allowDeviceCredentials,
                BiometricPrompt.CryptoObject(unsealCipher)
            )
            plaintext = withContext(Dispatchers.IO) {
                val authenticatedCipher = outcome.cryptoObject?.cipher
                    ?: throw SecurityException("Authentication failed - no cipher returned")
                xWingKeyStore.open(record, authenticatedCipher, payload, info)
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

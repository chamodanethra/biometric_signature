package com.visionflutter.biometric_signature

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.KeyProtection
import android.security.keystore.UserNotAuthenticatedException
import java.io.File
import java.security.GeneralSecurityException
import java.security.InvalidAlgorithmParameterException
import java.security.InvalidKeyException
import java.security.KeyPair
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.Security
import java.security.cert.Certificate
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.RSAKeyGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.SecretKeySpec

/**
 * Attestation was requested but the device could not produce an attested key.
 *
 * [isTransient] is true when the keystore reported that retrying later is likely
 * to succeed (e.g. remotely provisioned attestation keys are not available yet).
 */
class KeyAttestationException(
    message: String,
    cause: Throwable? = null,
    val isTransient: Boolean = false
) : Exception(message, cause) {
    val errorCode: BiometricError
        get() = if (isTransient) BiometricError.NOT_AVAILABLE else BiometricError.NOT_SUPPORTED
}

fun attestationRequiresApi24Failure() =
    KeyAttestationException("Key attestation requires Android 7.0 (API 24) or newer")

/**
 * What `createKeys` returns when it fails for this reason. The attestation
 * fields are what tells the failure apart from others with the same code, such
 * as an unavailable sensor.
 */
internal fun KeyAttestationException.toCreationResult() = KeyCreationResult(
    code = errorCode,
    error = message,
    attestationErrorCode = errorCode,
    attestationError = message
)

/** Whether this mode accepts an unattested key after [failure]. */
fun AttestationMode.allowsFallback(failure: KeyAttestationException): Boolean = when (this) {
    AttestationMode.ENFORCE_ON_CHALLENGE -> false
    AttestationMode.ENFORCE_ON_CHALLENGE_IF_SUPPORTED -> !failure.isTransient
    AttestationMode.PREFERRED, AttestationMode.DISABLED -> true
}

internal fun isHardwareBackedSecurityLevel(level: KeySecurityLevel?): Boolean =
    level != null && level != KeySecurityLevel.SOFTWARE

/**
 * Thrown when `requireHardwareBacked` or `unlockedDeviceRequired` is
 * requested but the device cannot enforce it. Mapped to
 * [BiometricError.NOT_SUPPORTED].
 */
internal class KeyPolicyUnsupportedException(message: String) : UnsupportedOperationException(message)

/**
 * Why this device can't create a key with `unlockedDeviceRequired`, or `null`
 * if it can. On Android 12 to 14 the Keystore neither creates nor uses such a
 * key without a secure lock screen, whether or not the key also requires
 * authentication. Android 15 fixed that.
 */
internal fun unlockedDeviceRequiredFailure(sdkInt: Int, isDeviceSecure: Boolean): KeyCreationResult? = when {
    sdkInt < Build.VERSION_CODES.P -> KeyCreationResult(
        code = BiometricError.NOT_SUPPORTED,
        error = "unlockedDeviceRequired requires Android 9.0 (API 28) or newer"
    )
    sdkInt in Build.VERSION_CODES.S..Build.VERSION_CODES.UPSIDE_DOWN_CAKE && !isDeviceSecure -> KeyCreationResult(
        code = BiometricError.PASSCODE_NOT_SET,
        error = "unlockedDeviceRequired requires a PIN, pattern or password on Android 12 to 14"
    )
    else -> null
}

/**
 * How an imported AES key that seals a software decryption key is protected:
 * decrypt-only, with the same authentication and enrollment rules as the
 * signing keys [KeyManager] generates.
 */
internal fun wrapKeyProtection(
    useDeviceCredentials: Boolean,
    invalidateOnEnrollment: Boolean,
    requireAuthentication: Boolean,
    unlockedDeviceRequired: Boolean = false
): KeyProtection {
    val builder = KeyProtection.Builder(KeyProperties.PURPOSE_DECRYPT)
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setUserAuthenticationRequired(requireAuthentication)
    if (unlockedDeviceRequired && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
        builder.setUnlockedDeviceRequired(true)
    }
    if (!requireAuthentication) return builder.build()
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        val authType = if (useDeviceCredentials) {
            KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
        } else {
            KeyProperties.AUTH_BIOMETRIC_STRONG
        }
        builder.setUserAuthenticationParameters(0, authType)
    } else {
        @Suppress("DEPRECATION")
        builder.setUserAuthenticationValidityDurationSeconds(-1)
    }
    // Always set: the keystore's own default is `true`.
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
        builder.setInvalidatedByBiometricEnrollment(invalidateOnEnrollment)
    }
    return builder.build()
}

/**
 * Runs [generate] with StrongBox requested and, if that fails and the attempt
 * was [strongBoxBacked], once more in the TEE. [cleanUp] runs after every failed
 * attempt so a partial keystore entry never survives it. The last failure is
 * rethrown unchanged.
 */
internal fun <T> generateWithTeeRetry(
    strongBoxBacked: Boolean,
    generate: (useStrongBox: Boolean) -> T,
    cleanUp: () -> Unit
): T {
    try {
        return generate(true)
    } catch (strongBoxFailure: Exception) {
        cleanUp()
        if (!strongBoxBacked) throw strongBoxFailure
    }
    try {
        return generate(false)
    } catch (teeFailure: Exception) {
        cleanUp()
        throw teeFailure
    }
}

/**
 * Runs [generateAttested] and, if [attestationMode] accepts its
 * [KeyAttestationException], generates an unattested key instead, reporting
 * the failure alongside it. The unattested attempt gets the same TEE retry
 * ([generateWithTeeRetry]): StrongBox may just have failed for reasons
 * unrelated to attestation, and the fallback exists to still hand back a key.
 */
internal fun generateWithAttestationFallback(
    attestationMode: AttestationMode,
    generateAttested: () -> GeneratedKey,
    unattestedStrongBoxBacked: Boolean,
    generateUnattested: (useStrongBox: Boolean) -> KeyPair,
    cleanUp: () -> Unit
): GeneratedKey = try {
    generateAttested()
} catch (failure: KeyAttestationException) {
    if (!attestationMode.allowsFallback(failure)) throw failure
    GeneratedKey(generateWithTeeRetry(unattestedStrongBoxBacked, generateUnattested, cleanUp), null, failure)
}

/**
 * A generated keystore key plus its attestation chain (null when attestation
 * was not requested or fell back). [attestationFailure] is set when a
 * challenge was provided but the [AttestationMode] accepted an unattested key.
 */
data class GeneratedKey(
    val keyPair: KeyPair,
    val attestationCertChain: List<ByteArray>?,
    val attestationFailure: KeyAttestationException? = null
)

/**
 * Where a keystore key lives and what it takes to use it, as reported in
 * `KeyInfo`. A field is null when it doesn't apply or couldn't be read.
 */
data class KeyDescription(
    val securityLevel: KeySecurityLevel?,
    val requiresAuthentication: Boolean?,
    val invalidatedByBiometricEnrollment: Boolean?,
    val allowsDeviceCredentials: Boolean?
) {
    companion object {
        val UNKNOWN = KeyDescription(null, null, null, null)
    }
}

/**
 * Maps a key's keystore security level to [KeySecurityLevel].
 *
 * API 31+ reports the level itself ([platformLevel], a
 * `KeyProperties.SECURITY_LEVEL_*` value). Earlier versions only report
 * whether the key is [insideSecureHardware], which on API 28–30 can be
 * StrongBox or the TEE when the device has StrongBox, so that case is
 * [KeySecurityLevel.SECURE_HARDWARE]. API 24–27 predate StrongBox.
 */
internal fun keySecurityLevelFor(
    sdkInt: Int,
    platformLevel: Int?,
    insideSecureHardware: Boolean,
    deviceHasStrongBox: Boolean
): KeySecurityLevel? {
    if (sdkInt >= Build.VERSION_CODES.S) {
        return when (platformLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> KeySecurityLevel.STRONG_BOX
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> KeySecurityLevel.TRUSTED_ENVIRONMENT
            KeyProperties.SECURITY_LEVEL_SOFTWARE -> KeySecurityLevel.SOFTWARE
            KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> KeySecurityLevel.SECURE_HARDWARE
            else -> null
        }
    }
    return when {
        !insideSecureHardware -> KeySecurityLevel.SOFTWARE
        sdkInt >= Build.VERSION_CODES.P && deviceHasStrongBox -> KeySecurityLevel.SECURE_HARDWARE
        else -> KeySecurityLevel.TRUSTED_ENVIRONMENT
    }
}

/**
 * The effective user-authentication policy of a keystore key.
 *
 * [invalidatedByBiometricEnrollment] is null below API 24, which has no
 * getter and always invalidates auth-bound keys. [userAuthenticationType] is
 * null below API 30: the plugin creates keys there with a validity of -1,
 * which only a biometric can satisfy, so device credentials never unlock them.
 */
internal fun keyPolicyFor(
    securityLevel: KeySecurityLevel?,
    userAuthenticationRequired: Boolean,
    invalidatedByBiometricEnrollment: Boolean?,
    userAuthenticationType: Int?
): KeyDescription {
    if (!userAuthenticationRequired) {
        return KeyDescription(securityLevel, false, null, null)
    }
    // Credential-enabled keys are bound to the lock-screen user ID, which
    // survives biometric enrollment, even when invalidation was requested.
    val allowsCredentials = userAuthenticationType?.let {
        (it and KeyProperties.AUTH_DEVICE_CREDENTIAL) != 0
    } ?: false
    return KeyDescription(
        securityLevel = securityLevel,
        requiresAuthentication = true,
        invalidatedByBiometricEnrollment = !allowsCredentials && (invalidatedByBiometricEnrollment ?: true),
        allowsDeviceCredentials = allowsCredentials
    )
}

/**
 * Signing aliases and orphaned X-Wing aliases, default first. Master
 * (decryption) keys and keys the plugin doesn't own are skipped.
 */
internal fun userAliasesFrom(keystoreAliases: Iterable<String>, xWingFiles: List<File> = emptyList()): List<String?> {
    val names = keystoreAliases.toSet()
    val defaultAlias = Constants.biometricKeyAlias(null)
    val aliases = xWingAliasesFrom(names, xWingFiles).toMutableSet()
    for (alias in names) {
        when {
            alias == defaultAlias -> aliases.add(null)
            alias.startsWith(Constants.KEY_ALIAS_PREFIX) ->
                aliases.add(alias.removePrefix(Constants.KEY_ALIAS_PREFIX))
        }
    }
    return aliases.sortedWith(nullsFirst(naturalOrder<String>()))
}

// Some older providers report deletion of an absent entry as a failure.
// A silent partial deletion is also a failure: verify before reusing the alias.
internal fun KeyStore.deleteIfPresent(alias: String) {
    if (containsAlias(alias)) {
        deleteEntry(alias)
        check(!containsAlias(alias)) { "Failed to remove a Keystore entry" }
    }
}

private fun rsaEncryptionPaddings(privateKey: PrivateKey): Array<String>? = try {
    KeyFactory.getInstance(privateKey.algorithm, Constants.KEYSTORE_PROVIDER)
        .getKeySpec(privateKey, KeyInfo::class.java)
        .encryptionPaddings
} catch (_: Exception) {
    null
}

internal fun KeyUseRequirements.accepts(key: KeyDescription, requiresUnlock: Boolean?): Boolean =
    (!authentication || key.requiresAuthentication == true) &&
    (!hardware || isHardwareBackedSecurityLevel(key.securityLevel)) &&
    (!unlocked || requiresUnlock == true) &&
    (!enrollment || (key.invalidatedByBiometricEnrollment == true && key.allowsDeviceCredentials == false)) &&
    (!biometricOnly || key.allowsDeviceCredentials == false)

// The plugin also builds with the 36.0 SDK. Read only the documented
// 36.1+ public accessor, leaving unknown metadata unknown on older devices.
private fun hasUnlockAccessor(): Boolean =
    Build.VERSION.SDK_INT > 36 ||
        (Build.VERSION.SDK_INT == 36 && Build.getMinorSdkVersion(Build.VERSION.SDK_INT_FULL) >= 1)

private fun KeyInfo.requiresUnlock(): Boolean? {
    if (!hasUnlockAccessor()) return null
    return try {
        KeyInfo::class.java.getMethod("isUnlockedDeviceRequired").invoke(this) as Boolean
    } catch (_: ReflectiveOperationException) {
        null
    }
}

/**
 * Opens the cipher used to decrypt an RSA payload, preferring OAEP with both digests pinned.
 *
 * Inspects [KeyInfo.encryptionPaddings] (failing closed with `allowsPkcs1 = false` if unreadable)
 * so PKCS#1 v1.5 is only attempted for legacy keys that explicitly authorize it.
 * [KeyPermanentlyInvalidatedException] and [UserNotAuthenticatedException] are always rethrown
 * directly instead of triggering any transformation fallback.
 */
internal fun openRsaDecryptCipher(
    privateKey: PrivateKey,
    encryptionPaddings: Array<String>? = rsaEncryptionPaddings(privateKey),
    cipherFactory: (String) -> Cipher = { Cipher.getInstance(it) },
    allowLegacyPkcs1: Boolean = true
): Cipher {
    val allowsOaep = encryptionPaddings == null ||
        encryptionPaddings.contains(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
    val allowsPkcs1 = allowLegacyPkcs1 &&
        encryptionPaddings?.contains(KeyProperties.ENCRYPTION_PADDING_RSA_PKCS1) == true

    var oaepFailure: GeneralSecurityException? = null
    if (allowsOaep) {
        try {
            return cipherFactory(Constants.RSA_OAEP_TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, privateKey, Constants.RSA_OAEP_SHA256_MGF1_SHA1)
            }
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw e
        } catch (e: UserNotAuthenticatedException) {
            throw e
        } catch (e: GeneralSecurityException) {
            try {
                return cipherFactory(Constants.RSA_OAEP_SHA256_TRANSFORMATION).apply {
                    init(Cipher.DECRYPT_MODE, privateKey)
                }
            } catch (fallbackError: KeyPermanentlyInvalidatedException) {
                throw fallbackError
            } catch (fallbackError: UserNotAuthenticatedException) {
                throw fallbackError
            } catch (fallbackError: GeneralSecurityException) {
                oaepFailure = fallbackError
            }
        }
    }

    if (allowsPkcs1) {
        return cipherFactory(Constants.RSA_PKCS1_TRANSFORMATION).apply {
            init(Cipher.DECRYPT_MODE, privateKey)
        }
    }

    throw oaepFailure ?: InvalidKeyException("RSA key does not authorize OAEP decryption")
}

class KeyManager(private val appContext: Context, private val fileIO: FileIOHelper) {
    private val unlockReceipts by lazy { UnlockReceipts(appContext.noBackupFilesDir) }

    /**
     * Generates the signing key for [keyAlias] in the keystore as [spec]
     * describes it. [enableDecryption] only applies to RSA keys, which then
     * also decrypt with OAEP; an EC key gets its decryption key separately
     * (hybrid mode).
     *
     * StrongBox is requested only for the algorithms it implements
     * ([KeyAlgorithmSpec.strongBoxEligible]); every other key is generated in
     * the TEE.
     */
    internal fun generateSigningKeyInKeyStore(
        spec: KeyAlgorithmSpec,
        keyAlias: String?,
        useDeviceCredentials: Boolean,
        invalidateOnEnrollment: Boolean,
        enableDecryption: Boolean,
        requireAuthentication: Boolean,
        attestationChallenge: ByteArray? = null,
        attestationMode: AttestationMode = AttestationMode.ENFORCE_ON_CHALLENGE,
        unlockedDeviceRequired: Boolean = false
    ): GeneratedKey {
        val decrypts = enableDecryption && spec.isRsa
        val purposes = if (decrypts) {
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_DECRYPT
        } else {
            KeyProperties.PURPOSE_SIGN
        }

        val alias = Constants.biometricKeyAlias(keyAlias)

        fun specFor(useStrongBox: Boolean, challenge: ByteArray?): KeyGenParameterSpec {
            val builder = KeyGenParameterSpec.Builder(alias, purposes)
                .setUserAuthenticationRequired(requireAuthentication)

            // ML-DSA hashes internally and takes its parameter set from the
            // generator's algorithm name, so it has neither.
            spec.digest?.let { builder.setDigests(it) }
            spec.rsaKeySizeBits?.let {
                builder.setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
                    .setAlgorithmParameterSpec(RSAKeyGenParameterSpec(it, RSAKeyGenParameterSpec.F4))
            }
            spec.ecCurve?.let { builder.setAlgorithmParameterSpec(ECGenParameterSpec(it)) }

            if (decrypts) {
                builder.setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                tryPinOaepMgf1Digest(builder)
            }

            if (unlockedDeviceRequired && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                builder.setUnlockedDeviceRequired(true)
            }
            if (requireAuthentication) {
                configurePerOperationAuth(builder, useDeviceCredentials)
                configureInvalidation(builder, invalidateOnEnrollment)
            }
            if (useStrongBox && spec.strongBoxEligible) tryEnableStrongBox(builder)
            applyAttestationChallenge(builder, challenge)
            return builder.build()
        }

        return generateKeyPairWithOptionalAttestation(
            spec.keystoreAlgorithm, alias, attestationChallenge, attestationMode, ::specFor
        ).also { generated ->
            if (unlockedDeviceRequired && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
                !hasUnlockAccessor()) {
                // Recording evidence for future policy upgrades must not cause
                // legacy provisioning to lose a successfully generated key.
                try {
                    unlockReceipts.record(keyAlias, generated.keyPair.public.encoded)
                } catch (_: Exception) {
                    // No matching receipt means strict use will fail closed.
                }
            }
        }
    }

    /**
     * Throws [InvalidAlgorithmParameterException] if the Keystore refuses every
     * key that needs authentication this way: without a screen lock, or without
     * enrolled biometrics if the key accepts nothing else.
     *
     * Initializing a generator is enough to find out, on every Android version,
     * and creates nothing. So ask before deleting the key to be replaced: once
     * that is gone, the same refusal leaves the alias without a key.
     */
    fun checkAuthenticationPolicy(useDeviceCredentials: Boolean, invalidateOnEnrollment: Boolean) {
        // The policy decides, not the algorithm. P-256 works on every device.
        val builder = KeyGenParameterSpec.Builder(Constants.biometricKeyAlias(null), KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
        configurePerOperationAuth(builder, useDeviceCredentials)
        configureInvalidation(builder, invalidateOnEnrollment)
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, Constants.KEYSTORE_PROVIDER)
            .initialize(builder.build())
    }

    /**
     * Whether this device can generate a signing key of [type]. Only the
     * ML-DSA types depend on the device; see [mlDsaSupported].
     */
    fun isKeyTypeSupported(type: KeyType): Boolean {
        val spec = keyAlgorithmSpecFor(type)
        if (!spec.isMlDsa) return Build.VERSION.SDK_INT >= spec.minSdk
        if (Build.VERSION.SDK_INT < ML_DSA_MIN_SDK) return false
        return mlDsaSupported(
            Build.VERSION.SDK_INT,
            keystoreFeatureOk = appContext.packageManager.hasSystemFeature(
                PackageManager.FEATURE_HARDWARE_KEYSTORE,
                ML_DSA_KEYSTORE_FEATURE_VERSION
            ),
            providerHasGenerator = runCatching {
                Security.getProvider(Constants.KEYSTORE_PROVIDER)
                    ?.getService("KeyPairGenerator", spec.keystoreAlgorithm) != null
            }.getOrDefault(false)
        )
    }

    /**
     * Runs key generation, adding attestation-specific failure handling.
     *
     * Without a challenge the behavior is identical to the pre-attestation
     * code path: a single attempt with StrongBox enabled best-effort, any
     * failure propagating unchanged to the caller.
     *
     * With a challenge, failures are handled deliberately because attestation
     * is an explicit opt-in that must not silently degrade: StrongBox devices
     * can fail attestation-chain generation (StrongBoxUnavailableException,
     * ProviderException) at generateKeyPair() time, where the builder-level
     * try/catch helpers cannot see them. A single TEE retry keeps the
     * attestation hardware-backed; it is skipped when StrongBox was never
     * requested, since it would only repeat the same (slow) TEE attempt. A
     * final failure removes any partial keystore entry so an unattested key
     * never shadows the alias.
     *
     * If [attestationMode] accepts the attestation failure, the key is
     * generated again without a challenge; see [generateWithAttestationFallback].
     */
    private fun generateKeyPairWithOptionalAttestation(
        keyAlgorithm: String,
        alias: String,
        attestationChallenge: ByteArray?,
        attestationMode: AttestationMode,
        specFor: (useStrongBox: Boolean, challenge: ByteArray?) -> KeyGenParameterSpec
    ): GeneratedKey {
        fun generate(spec: KeyGenParameterSpec): KeyPair {
            val kpg = KeyPairGenerator.getInstance(keyAlgorithm, Constants.KEYSTORE_PROVIDER)
            kpg.initialize(spec)
            return kpg.generateKeyPair()
        }

        if (attestationChallenge == null) {
            return GeneratedKey(generate(specFor(true, null)), null)
        }

        val unattestedSpec = specFor(true, null)
        return generateWithAttestationFallback(
            attestationMode,
            { generateAttestedKeyPair(alias, attestationChallenge, ::generate, specFor) },
            isStrongBoxBacked(unattestedSpec),
            { useStrongBox -> generate(if (useStrongBox) unattestedSpec else specFor(false, null)) },
            { deleteEntryQuietly(alias) }
        )
    }

    private fun generateAttestedKeyPair(
        alias: String,
        attestationChallenge: ByteArray,
        generate: (KeyGenParameterSpec) -> KeyPair,
        specFor: (useStrongBox: Boolean, challenge: ByteArray?) -> KeyGenParameterSpec
    ): GeneratedKey {
        // applyAttestationChallenge skips the setter below API 24, so without
        // this the keystore would generate a key only to reject it as unattested.
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) throw attestationRequiresApi24Failure()

        val spec = specFor(true, attestationChallenge)
        val keyPair = try {
            generateWithTeeRetry(
                isStrongBoxBacked(spec),
                { useStrongBox -> generate(if (useStrongBox) spec else specFor(false, attestationChallenge)) },
                { deleteEntryQuietly(alias) }
            )
        } catch (e: Exception) {
            throw attestationFailure(e)
        }

        val chain = runCatching {
            val keyStore = KeyStore.getInstance(Constants.KEYSTORE_PROVIDER).apply { load(null) }
            attestationChainOf(keyStore.getCertificateChain(alias))
        }.getOrNull()
        if (chain == null) {
            // Never hand back an unattested key the caller believes is attested.
            deleteEntryQuietly(alias)
            throw KeyAttestationException("Keystore returned no key attestation certificate chain")
        }
        return GeneratedKey(keyPair, chain)
    }

    /**
     * The DER-encoded chain (leaf first) if [certificates] is a key attestation
     * chain: at least two certificates, with the Android key attestation
     * extension on the leaf. An unattested key's single self-signed keystore
     * certificate yields null. Never throws.
     */
    fun attestationChainOf(certificates: Array<out Certificate>?): List<ByteArray>? {
        if (certificates == null || certificates.size < 2) return null
        val leaf = certificates[0] as? X509Certificate ?: return null
        return try {
            if (leaf.getExtensionValue(Constants.KEY_ATTESTATION_EXTENSION_OID) == null) null
            else certificates.map { it.encoded }
        } catch (_: Exception) {
            null
        }
    }

    private fun isStrongBoxBacked(spec: KeyGenParameterSpec): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && spec.isStrongBoxBacked

    private fun deleteEntryQuietly(alias: String) {
        runCatching {
            KeyStore.getInstance(Constants.KEYSTORE_PROVIDER)
                .apply { load(null) }
                .deleteEntry(alias)
        }
    }

    /**
     * Classifies a key-generation failure that happened with a challenge set.
     *
     * Keystore failures surface as ProviderException (StrongBoxUnavailableException
     * included) wrapping an android.security.KeyStoreException, and become a
     * [KeyAttestationException]. Keep the cause chain internal and report
     * only the failure category and, if available, the Keystore error code.
     * Anything else (e.g. an invalid parameter) is returned
     * unchanged, so the generic error mapping classifies it exactly as it would
     * without a challenge.
     */
    private fun attestationFailure(e: Exception): Exception {
        if (e !is ProviderException) return e
        val causes = causeChain(e)
        return if (isTransientKeystoreFailure(causes)) {
            KeyAttestationException(
                "Key attestation is temporarily unavailable, retry later",
                e,
                isTransient = true
            )
        } else {
            val numericCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                causes.filterIsInstance<android.security.KeyStoreException>().firstOrNull()?.numericErrorCode
            } else null
            val message = if (numericCode != null) {
                "Key attestation failed (code=$numericCode)"
            } else {
                "Key attestation failed"
            }
            KeyAttestationException(message, e)
        }
    }

    private fun causeChain(e: Throwable): List<Throwable> {
        val chain = mutableListOf<Throwable>()
        var current: Throwable? = e
        while (current != null && current !in chain) {
            chain.add(current)
            current = current.cause
        }
        return chain
    }

    /**
     * Whether the keystore marked the failure transient, i.e. retrying later is
     * likely to succeed (attestation keys still being provisioned, secure
     * hardware busy, ...). The flag is public API from Android 13 (API 33);
     * earlier versions don't expose it, so their failures count as permanent.
     */
    private fun isTransientKeystoreFailure(causes: List<Throwable>): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return false
        for (cause in causes) {
            if (cause is android.security.KeyStoreException && cause.isTransientFailure) return true
        }
        return false
    }

    /**
     * Requests an attestation certificate chain for the key. Attested
     * generation rejects API 23 before building a spec; the guard here keeps
     * the setter call itself legal there.
     */
    private fun applyAttestationChallenge(
        builder: KeyGenParameterSpec.Builder,
        attestationChallenge: ByteArray?
    ) {
        if (attestationChallenge != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            builder.setAttestationChallenge(attestationChallenge)
        }
    }

    /**
     * Imports [wrapKey], the AES key that sealed a hybrid key's decryption key.
     * From here on it can only unseal it, under the policy given.
     */
    fun importMasterKey(
        keyAlias: String?,
        wrapKey: ByteArray,
        useDeviceCredentials: Boolean,
        invalidateOnEnrollment: Boolean,
        requireAuthentication: Boolean,
        unlockedDeviceRequired: Boolean = false
    ) {
        KeyStore.getInstance(Constants.KEYSTORE_PROVIDER).apply { load(null) }.setEntry(
            Constants.masterKeyAlias(keyAlias),
            KeyStore.SecretKeyEntry(SecretKeySpec(wrapKey, KeyProperties.KEY_ALGORITHM_AES)),
            wrapKeyProtection(
                useDeviceCredentials,
                invalidateOnEnrollment,
                requireAuthentication,
                unlockedDeviceRequired
            )
        )
    }

    /**
     * Returns the effective [KeySecurityLevel] of a keystore-stored secret key,
     * or `null` if its metadata cannot be read.
     */
    internal fun secretKeySecurityLevel(secretKey: SecretKey): KeySecurityLevel? {
        val info = try {
            SecretKeyFactory.getInstance(secretKey.algorithm, Constants.KEYSTORE_PROVIDER)
                .getKeySpec(secretKey, android.security.keystore.KeyInfo::class.java)
                as android.security.keystore.KeyInfo
        } catch (_: Exception) {
            return null
        }
        @Suppress("DEPRECATION")
        val insideSecureHardware = Build.VERSION.SDK_INT < Build.VERSION_CODES.S && info.isInsideSecureHardware
        return keySecurityLevelFor(
            Build.VERSION.SDK_INT,
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) info.securityLevel else null,
            insideSecureHardware,
            deviceHasStrongBox()
        )
    }

    internal fun masterKeySecurityLevel(keyAlias: String?): KeySecurityLevel? {
        val keyStore = KeyStore.getInstance(Constants.KEYSTORE_PROVIDER).apply { load(null) }
        val secretKey = keyStore.getKey(Constants.masterKeyAlias(keyAlias), null) as? SecretKey
            ?: return null
        return secretKeySecurityLevel(secretKey)
    }

    // An early v2 pair may never have been opened by this version. Retain
    // its only reversible name even if deletion stops after the signer.
    private fun KeyStore.deleteSigner(keyAlias: String?) {
        val signer = Constants.biometricKeyAlias(keyAlias)
        if (!containsAlias(signer)) return
        fileIO.backfillXWingIndex(keyAlias) {
            fileIO.hasNoBackupFile(xWingRecordFilename(keyAlias)) ||
                containsAlias(xWingWrapKeyAlias(keyAlias)) || containsAlias(xWingBindingAlias(keyAlias))
        }
        deleteIfPresent(signer)
    }

    fun deleteKeysForAlias(keyAlias: String?, stagingXWing: Boolean = false) {
        val keyStore = KeyStore.getInstance(Constants.KEYSTORE_PROVIDER).apply { load(null) }

        keyStore.deleteSigner(keyAlias)
        keyStore.deleteIfPresent(Constants.masterKeyAlias(keyAlias))

        unlockReceipts.delete(keyAlias)
        fileIO.deleteEcFilesForAlias(keyAlias)

        // An X-Wing decryption key belongs to the alias as well.
        XWingKeyStore(fileIO).delete(keyAlias, stagingXWing)
    }

    fun deleteAllKeys() {
        val keyStore = KeyStore.getInstance(Constants.KEYSTORE_PROVIDER).apply { load(null) }

        // Delete all plugin-managed keys from KeyStore
        val aliases = keyStore.aliases().toList()
        for (alias in aliases) {
            when {
                alias == Constants.biometricKeyAlias(null) -> keyStore.deleteSigner(null)
                alias.startsWith(Constants.KEY_ALIAS_PREFIX) ->
                    keyStore.deleteSigner(alias.removePrefix(Constants.KEY_ALIAS_PREFIX))
                alias == Constants.masterKeyAlias(null) || alias.startsWith(Constants.MASTER_KEY_ALIAS_PREFIX) ->
                    keyStore.deleteIfPresent(alias)
            }
        }

        // Delete all plugin-managed files from both noBackupFilesDir and legacy filesDir
        fileIO.deleteAllEcFiles()

        XWingKeyStore(fileIO).deleteAll()
        unlockReceipts.deleteAll()
    }

    /**
     * Whether the signing key for [keyAlias] was created requiring user
     * authentication. Returns `true` (the safe default) when the key is missing
     * or its metadata cannot be read. Used to decide whether signing/decryption
     * must show a BiometricPrompt.
     */
    fun isUserAuthenticationRequired(keyAlias: String?): Boolean {
        val keyStore = KeyStore.getInstance(Constants.KEYSTORE_PROVIDER).apply { load(null) }
        val alias = Constants.biometricKeyAlias(keyAlias)
        val entry = keyStore.getEntry(alias, null) as? KeyStore.PrivateKeyEntry ?: return true
        return try {
            val factory = KeyFactory.getInstance(entry.privateKey.algorithm, Constants.KEYSTORE_PROVIDER)
            val info = factory.getKeySpec(entry.privateKey, android.security.keystore.KeyInfo::class.java)
            (info as android.security.keystore.KeyInfo).isUserAuthenticationRequired
        } catch (e: Exception) {
            true
        }
    }

    private fun signingInfo(key: PrivateKey): KeyInfo =
        KeyFactory.getInstance(key.algorithm, Constants.KEYSTORE_PROVIDER)
            .getKeySpec(key, KeyInfo::class.java) as KeyInfo

    internal fun requiresUnlock(alias: String?, entry: KeyStore.PrivateKeyEntry): Boolean? =
        try {
            if (hasUnlockAccessor()) {
                signingInfo(entry.privateKey).requiresUnlock()
            } else {
                true.takeIf { unlockReceipts.matches(alias, entry.certificate.publicKey.encoded) }
            }
        } catch (_: Exception) {
            null
        }

    // Called inside launchKeyOperation, before any prompt or silent use.
    // Hybrid decryption uses the wrapping key, so check both entries.
    internal fun enforceKeyUse(
        alias: String?, requirements: KeyUseRequirements,
        xWing: StoredXWingKey?, mode: KeyMode
    ) {
        val store = KeyStore.getInstance(Constants.KEYSTORE_PROVIDER).apply { load(null) }
        val entry = store.getEntry(Constants.biometricKeyAlias(alias), null) as? KeyStore.PrivateKeyEntry
            ?: throw KeyNotFoundException("Signing key not found")
        val unlocked = if (requirements.unlocked) requiresUnlock(alias, entry) else null
        if (!requirements.accepts(describeKey(entry.privateKey), unlocked)) {
            throw KeyPolicyUnsupportedException("Stored key does not meet the active policy")
        }
        val wrap = xWing?.wrapKey ?: if (mode == KeyMode.HYBRID_EC) {
            store.getKey(Constants.masterKeyAlias(alias), null) as? SecretKey
                ?: throw KeyPolicyUnsupportedException("Wrapping key metadata unavailable")
        } else return
        val accepted = try {
            val info = SecretKeyFactory.getInstance(wrap.algorithm, Constants.KEYSTORE_PROVIDER)
                .getKeySpec(wrap, KeyInfo::class.java) as KeyInfo
            // Older versions provision both keys with the same setting. Never
            // substitute a receipt for a failed or negative 36.1+ query.
            val wrapUnlocked = if (requirements.unlocked && hasUnlockAccessor()) info.requiresUnlock() else unlocked
            requirements.accepts(describeInfo(info), wrapUnlocked)
        } catch (_: Exception) {
            false
        }
        if (!accepted) {
            throw KeyPolicyUnsupportedException("Wrapping key does not meet the active policy")
        }
    }

    /**
     * Describes [privateKey], a key from this plugin's keystore. Never throws:
     * metadata that can't be read is reported as [KeyDescription.UNKNOWN].
     */
    fun describeKey(privateKey: PrivateKey): KeyDescription {
        val info = try {
            signingInfo(privateKey)
        } catch (_: Exception) {
            return KeyDescription.UNKNOWN
        }
        return describeInfo(info)
    }

    private fun describeInfo(info: KeyInfo): KeyDescription {
        // Deprecated in API 31 in favour of securityLevel, which is used there.
        @Suppress("DEPRECATION")
        val insideSecureHardware = Build.VERSION.SDK_INT < Build.VERSION_CODES.S && info.isInsideSecureHardware
        val securityLevel = keySecurityLevelFor(
            Build.VERSION.SDK_INT,
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) info.securityLevel else null,
            insideSecureHardware,
            deviceHasStrongBox()
        )
        return keyPolicyFor(
            securityLevel,
            info.isUserAuthenticationRequired,
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) info.isInvalidatedByBiometricEnrollment else null,
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) info.userAuthenticationType else null
        )
    }

    /**
     * Whether [privateKey], a key from this plugin's keystore, may decrypt:
     * an RSA key created to. False if its metadata can't be read.
     */
    fun decrypts(privateKey: PrivateKey): Boolean = try {
        val factory = KeyFactory.getInstance(privateKey.algorithm, Constants.KEYSTORE_PROVIDER)
        val info = factory.getKeySpec(privateKey, android.security.keystore.KeyInfo::class.java)
        (info as android.security.keystore.KeyInfo).purposes and KeyProperties.PURPOSE_DECRYPT != 0
    } catch (_: Exception) {
        false
    }

    /** Includes interrupted creations and deletions, even without a signer. */
    fun listUserAliases(): List<String?> {
        val keyStore = KeyStore.getInstance(Constants.KEYSTORE_PROVIDER).apply { load(null) }
        val names = keyStore.aliases().toList().toSet()
        val files = fileIO.xWingFiles()
        val aliases = userAliasesFrom(names, files)
        val filenames = files.mapTo(mutableSetOf()) { it.name }
        for (alias in aliases) {
            if (xWingIndexFilename(alias) !in filenames && hasXWingMaterial(alias, names, filenames)) {
                fileIO.backfillXWingIndex(alias)
            }
        }
        return aliases
    }

    fun keyExistsForAlias(keyAlias: String?): Boolean {
        val keyStore = KeyStore.getInstance(Constants.KEYSTORE_PROVIDER).apply { load(null) }
        return keyStore.containsAlias(Constants.biometricKeyAlias(keyAlias)) ||
            XWingKeyStore(fileIO).exists(keyAlias)
    }

    fun inferKeyModeFromKeystore(keyAlias: String?): KeyMode? {
        val keyStore = KeyStore.getInstance(Constants.KEYSTORE_PROVIDER).apply { load(null) }
        val alias = Constants.biometricKeyAlias(keyAlias)
        if (!keyStore.containsAlias(alias)) return null
        val entry = keyStore.getEntry(alias, null) as? KeyStore.PrivateKeyEntry ?: return null
        return modeForAlias(keyAlias, entry.certificate.publicKey.algorithm)
    }

    internal fun modeForAlias(keyAlias: String?, algorithm: String): KeyMode? {
        val filename = Constants.ecWrappedFilename(keyAlias)
        val wrappedExists = fileIO.hasEcFile(filename)
        return keyModeFor(algorithm, wrappedExists)
    }

    private fun configurePerOperationAuth(
        builder: KeyGenParameterSpec.Builder,
        useDeviceCredentials: Boolean
    ) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val authType = if (useDeviceCredentials) {
                KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
            } else {
                KeyProperties.AUTH_BIOMETRIC_STRONG
            }
            builder.setUserAuthenticationParameters(0, authType)
        } else {
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }
    }

    /**
     * Applies the caller's enrollment-invalidation choice to an auth-bound key.
     *
     * The setter is always called, never only for `true`: AndroidKeyStore's own
     * default is `true` (`mInvalidatedByBiometricEnrollment = true`), so skipping
     * the call for `false` left the platform default in place and silently
     * invalidated keys the caller asked to keep across enrollment changes.
     *
     * API 23 has no setter — those keys are always invalidated by the platform
     * when the enrolled fingerprints change.
     */
    private fun configureInvalidation(
        builder: KeyGenParameterSpec.Builder,
        invalidateOnEnrollment: Boolean
    ) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            builder.setInvalidatedByBiometricEnrollment(invalidateOnEnrollment)
        }
    }

    /**
     * Authorises SHA-1 as the OAEP MGF1 digest so the key matches the parameters decryption pins.
     *
     * Before API 35 a key carried no MGF1 authorisation at all and AndroidKeyStore always used
     * SHA-1. From API 35 the set is explicit, and a key that does not declare one falls back to a
     * platform default — the same undocumented behaviour this fix removes from the decrypt side.
     * Declaring SHA-1 records today's value rather than inheriting whatever the default becomes.
     * Best-effort: an unsupported builder call must not stop key creation.
     */
    private fun tryPinOaepMgf1Digest(builder: KeyGenParameterSpec.Builder) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            try {
                builder.setMgf1Digests(KeyProperties.DIGEST_SHA1)
            } catch (_: Throwable) {}
        }
    }

    private fun deviceHasStrongBox(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            appContext.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

    private fun tryEnableStrongBox(builder: KeyGenParameterSpec.Builder) {
        if (deviceHasStrongBox()) {
            try {
                builder.setIsStrongBoxBacked(true)
            } catch (_: Throwable) {}
        }
    }
}

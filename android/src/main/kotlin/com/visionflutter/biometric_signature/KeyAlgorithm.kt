package com.visionflutter.biometric_signature

import android.security.keystore.KeyProperties
import java.security.PublicKey
import java.security.interfaces.ECKey
import java.security.interfaces.RSAKey

// Everything here is free of Android framework calls (the `KeyProperties`
// references are compile-time constants), so plain JVM unit tests cover it.

/**
 * ML-DSA names as the keystore spells them. `KeyProperties` has constants for
 * them from API 37 on; the plugin compiles against API 35, so they are spelled
 * out here.
 */
internal const val ML_DSA_FAMILY = "ML-DSA"

/** Android 17, the first release whose keystore can hold ML-DSA keys. */
internal const val ML_DSA_MIN_SDK = 37

/**
 * The `android.hardware.hardware_keystore` feature version that stands for
 * "the TEE runs KeyMint 5 or later", which is what ML-DSA needs.
 */
internal const val ML_DSA_KEYSTORE_FEATURE_VERSION = 500

/** The ML-DSA parameter sets the keystore supports. */
internal enum class MlDsaParameterSet(val label: String, val publicKeyBytes: Int, val oidSuffix: Byte) {
    ML_DSA_65("ML-DSA-65", 1952, 0x12),
    ML_DSA_87("ML-DSA-87", 2592, 0x13);

    /** The public key size in bits, reported as the key size. */
    val publicKeyBits: Int get() = publicKeyBytes * 8
}

/**
 * How the keystore generates a signing key of one [KeyType].
 *
 * [digest] is null for algorithms that hash internally (ML-DSA). StrongBox
 * only implements RSA-2048 and P-256, so [strongBoxEligible] is false for
 * everything else: requesting it there fails instead of falling back.
 */
internal data class KeyAlgorithmSpec(
    val keystoreAlgorithm: String,
    val rsaKeySizeBits: Int? = null,
    val ecCurve: String? = null,
    val digest: String? = null,
    val strongBoxEligible: Boolean = false,
    val supportsDecryption: Boolean = false,
    val minSdk: Int = 23
) {
    val isRsa: Boolean get() = keystoreAlgorithm == KeyProperties.KEY_ALGORITHM_RSA
    val isMlDsa: Boolean get() = keystoreAlgorithm.startsWith(ML_DSA_FAMILY)
}

internal fun keyAlgorithmSpecFor(type: KeyType): KeyAlgorithmSpec = when (type) {
    KeyType.RSA2048 -> KeyAlgorithmSpec(
        keystoreAlgorithm = KeyProperties.KEY_ALGORITHM_RSA,
        rsaKeySizeBits = 2048,
        digest = KeyProperties.DIGEST_SHA256,
        strongBoxEligible = true,
        supportsDecryption = true
    )

    KeyType.ECDSA_P256 -> KeyAlgorithmSpec(
        keystoreAlgorithm = KeyProperties.KEY_ALGORITHM_EC,
        ecCurve = "secp256r1",
        digest = KeyProperties.DIGEST_SHA256,
        strongBoxEligible = true,
        // Through hybrid mode: a separate software ECIES key does the decrypting.
        supportsDecryption = true
    )

    KeyType.RSA3072 -> KeyAlgorithmSpec(
        keystoreAlgorithm = KeyProperties.KEY_ALGORITHM_RSA,
        rsaKeySizeBits = 3072,
        digest = KeyProperties.DIGEST_SHA256,
        supportsDecryption = true
    )

    KeyType.ECDSA_P384 -> KeyAlgorithmSpec(
        keystoreAlgorithm = KeyProperties.KEY_ALGORITHM_EC,
        ecCurve = "secp384r1",
        digest = KeyProperties.DIGEST_SHA384
    )

    KeyType.ML_DSA65 -> KeyAlgorithmSpec(
        keystoreAlgorithm = MlDsaParameterSet.ML_DSA_65.label,
        minSdk = ML_DSA_MIN_SDK
    )

    KeyType.ML_DSA87 -> KeyAlgorithmSpec(
        keystoreAlgorithm = MlDsaParameterSet.ML_DSA_87.label,
        minSdk = ML_DSA_MIN_SDK
    )
}

/**
 * Whether this device's keystore can generate ML-DSA keys.
 *
 * All three must hold: the OS has the API, the TEE implements it
 * ([keystoreFeatureOk], the `hardware_keystore` feature at version 500), and
 * the AndroidKeyStore provider registered the generator
 * ([providerHasGenerator]; early Android 17 builds hide it behind a flag).
 */
internal fun mlDsaSupported(
    sdkInt: Int,
    keystoreFeatureOk: Boolean,
    providerHasGenerator: Boolean
): Boolean = sdkInt >= ML_DSA_MIN_SDK && keystoreFeatureOk && providerHasGenerator

/**
 * The algorithm and size of a signing key as the plugin reports them:
 * `"RSA"` / modulus bits, `"EC"` / curve bits, `"ML-DSA-65"` or `"ML-DSA-87"`
 * / public key bits.
 */
internal data class PublicKeyDescription(val algorithm: String, val keySizeBits: Int?)

/**
 * Describes [publicKey]. A keystore ML-DSA key only names its family
 * (`getAlgorithm()` is `"ML-DSA"` for every parameter set, as JEP 497
 * requires), so the parameter set is read from its encoding.
 */
internal fun describePublicKey(publicKey: PublicKey): PublicKeyDescription {
    val algorithm = publicKey.algorithm
    if (algorithm.startsWith(ML_DSA_FAMILY, ignoreCase = true)) {
        val parameterSet = mlDsaParameterSetFromSpki(publicKey.encoded)
        return PublicKeyDescription(parameterSet?.label ?: ML_DSA_FAMILY, parameterSet?.publicKeyBits)
    }
    val keySize = (publicKey as? RSAKey)?.modulus?.bitLength()
        ?: (publicKey as? ECKey)?.params?.order?.bitLength()
    return PublicKeyDescription(algorithm, keySize)
}

/**
 * The [KeyType] of a signing key, from its public key. Null for a key that
 * isn't one of the types this plugin creates.
 */
internal fun keyTypeOf(publicKey: PublicKey): KeyType? = keyTypeOf(describePublicKey(publicKey))

internal fun keyTypeOf(described: PublicKeyDescription): KeyType? = when (described.algorithm to described.keySizeBits) {
    "RSA" to 2048 -> KeyType.RSA2048
    "RSA" to 3072 -> KeyType.RSA3072
    "EC" to 256 -> KeyType.ECDSA_P256
    "EC" to 384 -> KeyType.ECDSA_P384
    MlDsaParameterSet.ML_DSA_65.label to MlDsaParameterSet.ML_DSA_65.publicKeyBits -> KeyType.ML_DSA65
    MlDsaParameterSet.ML_DSA_87.label to MlDsaParameterSet.ML_DSA_87.publicKeyBits -> KeyType.ML_DSA87
    else -> null
}

/** What `createKeys` creates for a request: the signing key's type, and what the alias decrypts with, if anything. */
internal data class KeySelection(val keyType: KeyType, val decryptionAlgorithm: DecryptionAlgorithm?)

/**
 * Picks what `createKeys` creates from its two preference lists
 * (`CreateKeysConfig.keyTypes` and `decryptionAlgorithms`).
 *
 * The key type decides first: the result is the first of [keyTypes] the
 * device supports that can decrypt with one of [decryptionAlgorithms], with
 * the first algorithm that works for it. X-Wing works beside every type,
 * where the device has it; classical decryption only with the types
 * [decryptsClassically] names. With no algorithm asked for, it is simply the
 * first supported type. Null if nothing in the lists can be created.
 *
 * The checks are callbacks because some cost something (the first X-Wing
 * check loads a native library), and are only made when the answer matters.
 */
internal fun selectKey(
    keyTypes: List<KeyType>,
    decryptionAlgorithms: List<DecryptionAlgorithm>,
    isKeyTypeSupported: (KeyType) -> Boolean,
    isXWingSupported: () -> Boolean,
    decryptsClassically: (KeyType) -> Boolean
): KeySelection? {
    for (keyType in keyTypes) {
        if (!isKeyTypeSupported(keyType)) continue
        if (decryptionAlgorithms.isEmpty()) return KeySelection(keyType, null)
        for (algorithm in decryptionAlgorithms) {
            val works = when (algorithm) {
                DecryptionAlgorithm.X_WING -> isXWingSupported()
                DecryptionAlgorithm.CLASSICAL -> decryptsClassically(keyType)
            }
            if (works) return KeySelection(keyType, algorithm)
        }
    }
    return null
}

/** The DER encoding of the OID arc `2.16.840.1.101.3.4.3`, which the ML-DSA OIDs (`.18`, `.19`) extend. */
private val ML_DSA_OID_PREFIX = byteArrayOf(0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x03)

/** Where an OID can start in a SubjectPublicKeyInfo: after two SEQUENCE headers of up to four bytes each. */
private const val SPKI_OID_SEARCH_LIMIT = 8

/**
 * The parameter set of an ML-DSA SubjectPublicKeyInfo, from its algorithm
 * OID. Null if [spki] isn't an ML-DSA key the plugin knows.
 */
internal fun mlDsaParameterSetFromSpki(spki: ByteArray?): MlDsaParameterSet? {
    if (spki == null) return null
    val lastStart = minOf(SPKI_OID_SEARCH_LIMIT, spki.size - ML_DSA_OID_PREFIX.size - 1)
    for (start in 0..lastStart) {
        if (ML_DSA_OID_PREFIX.indices.all { spki[start + it] == ML_DSA_OID_PREFIX[it] }) {
            val suffix = spki[start + ML_DSA_OID_PREFIX.size]
            return MlDsaParameterSet.values().firstOrNull { it.oidSuffix == suffix }
        }
    }
    return null
}

/**
 * The JCA `Signature` algorithm the plugin signs with for a key described by
 * [key]. It has to match the digest the key was generated with: SHA-256 for
 * RSA and P-256, SHA-384 for P-384. ML-DSA hashes internally and signs with
 * the pure variant and an empty context.
 */
internal fun jcaSignatureAlgorithmFor(key: PublicKeyDescription): String = when {
    key.algorithm.startsWith(ML_DSA_FAMILY, ignoreCase = true) -> key.algorithm
    key.algorithm == KeyProperties.KEY_ALGORITHM_RSA -> "SHA256withRSA"
    key.keySizeBits == 384 -> "SHA384withECDSA"
    else -> "SHA256withECDSA"
}

/**
 * How the key stored for an alias is used, from its public key's
 * [algorithm] and whether a wrapped decryption key sits next to it. Null
 * for a key the plugin can't have created.
 */
internal fun keyModeFor(algorithm: String, hasWrappedDecryptionKey: Boolean): KeyMode? = when {
    algorithm == KeyProperties.KEY_ALGORITHM_RSA -> KeyMode.RSA
    algorithm == KeyProperties.KEY_ALGORITHM_EC ->
        if (hasWrappedDecryptionKey) KeyMode.HYBRID_EC else KeyMode.EC_SIGN_ONLY
    algorithm.startsWith(ML_DSA_FAMILY, ignoreCase = true) -> KeyMode.ML_DSA
    else -> null
}

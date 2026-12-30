package com.visionflutter.biometric_signature

import java.io.DataInputStream
import java.io.File
import java.security.MessageDigest
import java.security.PublicKey
import javax.crypto.Mac
import javax.crypto.SecretKey

// X-Wing decryption keys (`DecryptionAlgorithm.xWing`): what is free of
// Android framework calls, so plain JVM unit tests cover it.
//
// X-Wing is ML-KEM-768 and X25519 combined (draft-connolly-cfrg-xwing-kem-11).
// A key is a 32-byte seed that everything else is derived from.

/** What `createKeys` reports when an X-Wing key is asked for and can't be created. */
internal const val X_WING_UNSUPPORTED_MESSAGE = "X-Wing decryption keys are not supported on this device"

/**
 * The longest HPKE `info` value `decrypt` accepts (`DecryptConfig.info`).
 * HPKE itself allows far more; this keeps a caller's mistake from being
 * hashed megabyte by megabyte.
 */
internal const val MAX_HPKE_INFO_BYTES = 65535

/** The algorithm name the plugin reports for an X-Wing decryption key. */
internal const val X_WING_ALGORITHM = "X-Wing"

/** The decapsulation key: a seed. */
internal const val X_WING_SEED_BYTES = 32

/** The encapsulation key: the ML-KEM-768 key (1184 bytes), then the X25519 key (32). */
internal const val X_WING_PUBLIC_KEY_BYTES = 1216

/** The public key size in bits, reported as the key size. */
internal const val X_WING_PUBLIC_KEY_BITS = X_WING_PUBLIC_KEY_BYTES * 8

/** A KEM ciphertext: the ML-KEM-768 ciphertext (1088 bytes), then the sender's X25519 key (32). */
internal const val X_WING_CIPHERTEXT_BYTES = 1120

/** The secret both sides derive, which HPKE turns into keys. */
internal const val X_WING_SHARED_SECRET_BYTES = 32

// ---- Names ------------------------------------------------------------------
//
// Deliberately without a prefix in common with the signing key's alias
// (`biometric_key[_alias]`) or the hybrid-EC master key's
// (`biometric_master_key[_alias]`): listing and deleting keys go by prefix,
// and an X-Wing key must never be taken for one of those.

private const val LEGACY_WRAP = "biometric_xwing_key"
private const val WRAP_PREFIX = "biometric_xwing.wrap."
private const val BINDING_PREFIX = "biometric_xwing.binding."
internal const val X_WING_RECORD_FILE_PREFIX = "biometric_xwing"
// Bound allocations even if an index has been damaged. Android Keystore
// aliases already have to fit in a Binder transaction.
internal const val MAX_X_WING_INDEX_BYTES = 1024 * 1024
private val INDEX_NAME = Regex("""biometric_xwing\.[0-9a-f]{64}\.alias""")

// A dot before the digest keeps new names disjoint from *every* old user
// alias. Include the signing key's namespace to distinguish null from "".
internal fun storedAliasId(userAlias: String?): String =
    MessageDigest.getInstance("SHA-256")
        .digest(Constants.biometricKeyAlias(userAlias).toByteArray(Charsets.UTF_8))
        .joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }

internal fun xWingWrapKeyAlias(userAlias: String?) = WRAP_PREFIX + storedAliasId(userAlias)
internal fun xWingBindingAlias(userAlias: String?) = BINDING_PREFIX + storedAliasId(userAlias)
internal fun xWingRecordFilename(userAlias: String?) =
    "$X_WING_RECORD_FILE_PREFIX.${storedAliasId(userAlias)}.bin"
internal fun xWingIndexFilename(userAlias: String?) =
    "$X_WING_RECORD_FILE_PREFIX.${storedAliasId(userAlias)}.alias"

internal fun isXWingIndexFile(name: String): Boolean = INDEX_NAME.matches(name)

internal fun legacyXWingWrapKeyAlias(userAlias: String?) =
    if (userAlias == null) LEGACY_WRAP else "${LEGACY_WRAP}_$userAlias"

internal fun isXWingKeyAlias(alias: String): Boolean =
    alias == LEGACY_WRAP || alias.startsWith("${LEGACY_WRAP}_") ||
        alias.startsWith(WRAP_PREFIX) || alias.startsWith(BINDING_PREFIX)

// Never turn an arbitrary Keystore alias into a path, even for old keys.
// Android file names have a 255-byte limit. Older builds needed ".tmp" too.
internal fun legacyXWingRecordFilename(userAlias: String?): String? {
    val name = if (userAlias == null) "$X_WING_RECORD_FILE_PREFIX.bin"
        else "${X_WING_RECORD_FILE_PREFIX}_$userAlias.bin"
    return name.takeIf { safeStoredKeyFilename(it) }
}

internal fun isXWingRecordFile(name: String): Boolean {
    val base = name.removeSuffix(".tmp")
    return base.endsWith(".bin") && (base == "$X_WING_RECORD_FILE_PREFIX.bin" ||
        base.startsWith("${X_WING_RECORD_FILE_PREFIX}_") || base.startsWith("$X_WING_RECORD_FILE_PREFIX."))
}

internal fun hasXWingMaterial(alias: String?, keyNames: Set<String>, filenames: Set<String>): Boolean =
    xWingRecordFilename(alias) in filenames || xWingWrapKeyAlias(alias) in keyNames ||
        xWingBindingAlias(alias) in keyNames

// The index is only a hint for enumeration. It must match its digest and
// point at actual key material. It never establishes existence or validity.
internal fun xWingAliasesFrom(keyNames: Set<String>, files: List<File>): Set<String?> {
    val aliases = mutableSetOf<String?>()
    val filenames = files.mapTo(mutableSetOf()) { it.name }
    for (name in keyNames) {
        when {
            name == LEGACY_WRAP -> aliases.add(null)
            name.startsWith("${LEGACY_WRAP}_") -> aliases.add(name.removePrefix("${LEGACY_WRAP}_"))
        }
    }
    for (file in files) {
        val name = file.name
        when {
            name == "$X_WING_RECORD_FILE_PREFIX.bin" -> aliases.add(null)
            name.startsWith("${X_WING_RECORD_FILE_PREFIX}_") && name.endsWith(".bin") && safeStoredKeyFilename(name) ->
                aliases.add(name.removePrefix("${X_WING_RECORD_FILE_PREFIX}_").removeSuffix(".bin"))
            isXWingIndexFile(name) && file.isFile -> {
                val signer = file.inputStream().use { stream ->
                    val length = stream.channel.size()
                    if (length !in 1..MAX_X_WING_INDEX_BYTES.toLong()) return@use null
                    val bytes = ByteArray(length.toInt())
                    DataInputStream(stream).readFully(bytes)
                    bytes.toString(Charsets.UTF_8)
                } ?: continue
                val alias = when {
                    signer == Constants.biometricKeyAlias(null) -> null
                    signer.startsWith(Constants.KEY_ALIAS_PREFIX) -> signer.removePrefix(Constants.KEY_ALIAS_PREFIX)
                    else -> continue
                }
                if (name != xWingIndexFilename(alias)) continue
                if (hasXWingMaterial(alias, keyNames, filenames)) aliases.add(alias)
            }
        }
    }
    return aliases
}

// ---- Public key encoding ------------------------------------------------------

/**
 * What precedes the raw key in an X-Wing SubjectPublicKeyInfo:
 * `SEQUENCE { SEQUENCE { OID 1.3.6.1.4.1.62253.25722 }, BIT STRING }`, with no
 * algorithm parameters. The OID is the one the X-Wing draft assigns, and the
 * one Bouncy Castle encodes X-Wing keys with.
 */
private val X_WING_SPKI_PREFIX = byteArrayOf(
    0x30, 0x82.toByte(), 0x04, 0xD4.toByte(),
    0x30, 0x0D,
    0x06, 0x0B, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x83.toByte(), 0xE6.toByte(), 0x2D, 0x81.toByte(), 0xC8.toByte(), 0x7A,
    0x03, 0x82.toByte(), 0x04, 0xC1.toByte(), 0x00
)

/**
 * Wraps a raw X-Wing public key in an X.509 SubjectPublicKeyInfo, the
 * encoding the plugin reports public keys in.
 */
internal fun xWingSpki(rawPublicKey: ByteArray): ByteArray {
    require(rawPublicKey.size == X_WING_PUBLIC_KEY_BYTES) {
        "An X-Wing public key has $X_WING_PUBLIC_KEY_BYTES bytes"
    }
    return X_WING_SPKI_PREFIX + rawPublicKey
}

/** The raw public key inside [spki], if [spki] is exactly what [xWingSpki] builds. Null for anything else. */
internal fun xWingRawPublicKey(spki: ByteArray): ByteArray? {
    if (spki.size != X_WING_SPKI_PREFIX.size + X_WING_PUBLIC_KEY_BYTES) return null
    if (!X_WING_SPKI_PREFIX.indices.all { spki[it] == X_WING_SPKI_PREFIX[it] }) return null
    return spki.copyOfRange(X_WING_SPKI_PREFIX.size, spki.size)
}

/**
 * An X-Wing public key as a [PublicKey], for the places that describe or
 * format keys. Android has no `KeyFactory` that could build one.
 */
internal class XWingPublicKey(rawPublicKey: ByteArray) : PublicKey {
    private val spki = xWingSpki(rawPublicKey)

    override fun getAlgorithm(): String = X_WING_ALGORITHM
    override fun getFormat(): String = "X.509"
    override fun getEncoded(): ByteArray = spki.clone()
}

// ---- The stored key -------------------------------------------------------------

/**
 * An X-Wing key as the plugin stores it: the public key in the clear, and the
 * seed sealed with AES-256-GCM under a key only the keystore holds.
 *
 * Layout: `"BSXW"`, a version byte, the raw public key, the 12-byte GCM IV,
 * then the sealed seed (32 bytes and the 16-byte tag). The seed's associated
 * data is a digest of everything before the IV, so a record whose header or
 * public key was changed no longer unseals.
 */
internal class XWingRecord(
    /** The raw public key: what senders encapsulate to. */
    val rawPublicKey: ByteArray,
    val iv: ByteArray,
    val sealedSeed: ByteArray
) {
    init {
        require(rawPublicKey.size == X_WING_PUBLIC_KEY_BYTES) {
            "An X-Wing public key has $X_WING_PUBLIC_KEY_BYTES bytes"
        }
        require(iv.size == IV_BYTES) { "The IV has $IV_BYTES bytes" }
        require(sealedSeed.size == SEALED_SEED_BYTES) { "The sealed seed has $SEALED_SEED_BYTES bytes" }
    }

    /** The public key as a SubjectPublicKeyInfo, the encoding the plugin reports. */
    val spki: ByteArray get() = xWingSpki(rawPublicKey)

    /** What the seed's encryption is bound to. */
    val associatedData: ByteArray get() = associatedData(rawPublicKey)

    fun encode(): ByteArray = clearPart(rawPublicKey) + iv + sealedSeed

    companion object {
        const val IV_BYTES = 12
        private const val TAG_BYTES = 16
        const val SEALED_SEED_BYTES = X_WING_SEED_BYTES + TAG_BYTES

        private val MAGIC = byteArrayOf('B'.code.toByte(), 'S'.code.toByte(), 'X'.code.toByte(), 'W'.code.toByte())
        private const val VERSION: Byte = 1
        private const val HEADER_BYTES = 5
        const val ENCODED_BYTES = HEADER_BYTES + X_WING_PUBLIC_KEY_BYTES + IV_BYTES + SEALED_SEED_BYTES

        /** What a record holds in the clear: the header and the public key. */
        private fun clearPart(rawPublicKey: ByteArray): ByteArray = MAGIC + VERSION + rawPublicKey

        /**
         * The associated data for a seed sealed for this key, known before the
         * record exists: SHA-256 of the record's clear part.
         */
        fun associatedData(rawPublicKey: ByteArray): ByteArray =
            MessageDigest.getInstance("SHA-256").digest(clearPart(rawPublicKey))

        /** Parses what [encode] wrote. Null for anything else, including a truncated file. */
        fun decode(bytes: ByteArray): XWingRecord? {
            if (bytes.size != ENCODED_BYTES) return null
            if (!bytes.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) return null
            if (bytes[MAGIC.size] != VERSION) return null
            val ivStart = HEADER_BYTES + X_WING_PUBLIC_KEY_BYTES
            return XWingRecord(
                rawPublicKey = bytes.copyOfRange(HEADER_BYTES, ivStart),
                iv = bytes.copyOfRange(ivStart, ivStart + IV_BYTES),
                sealedSeed = bytes.copyOfRange(ivStart + IV_BYTES, bytes.size)
            )
        }
    }
}

// ---- Authentication of the public record ------------------------------------

// The seed's GCM tag can only be checked after user authentication. A separate
// Keystore HMAC key lets getKeyInfo authenticate the record without a prompt.
// The HMAC key also marks the expected suite if the file and wrap key disappear.
// Each generation gets a fresh key. Hash variable-length inputs separately.
internal const val X_WING_TAG_BYTES = 32

internal fun XWingRecord.bindingTag(key: SecretKey, alias: String?, signer: ByteArray): ByteArray {
    val sha256 = MessageDigest.getInstance("SHA-256")
    return Mac.getInstance("HmacSHA256").run {
        init(key)
        update("biometric_signature/X-Wing/v2".toByteArray(Charsets.US_ASCII))
        update(sha256.digest(Constants.biometricKeyAlias(alias).toByteArray(Charsets.UTF_8)))
        update(sha256.digest(signer))
        doFinal(encode())
    }
}

internal class InvalidXWingKey : IllegalStateException("Incomplete or inconsistent X-Wing key")
internal class XWingAccessException(cause: Exception) : Exception("Cannot read X-Wing key", cause)

// Missing, damaged and unauthenticated records must never trigger the
// classical path, even when the signing key itself is still usable.
internal fun verifiedXWingRecord(
    bytes: ByteArray?,
    key: SecretKey,
    alias: String?,
    signer: ByteArray
): XWingRecord {
    val length = XWingRecord.ENCODED_BYTES
    if (bytes == null || bytes.size != length + X_WING_TAG_BYTES) throw InvalidXWingKey()
    val record = XWingRecord.decode(bytes.copyOf(length)) ?: throw InvalidXWingKey()
    val expected = record.bindingTag(key, alias, signer)
    if (!MessageDigest.isEqual(expected, bytes.copyOfRange(length, bytes.size))) throw InvalidXWingKey()
    return record
}

// ---- Payloads -------------------------------------------------------------------

/**
 * A payload an X-Wing key can't open: too short to be one, or, once the user
 * authenticated, not sealed to this key with this `info` or modified since.
 * The message says "payload", which is what maps it to `INVALID_INPUT`.
 */
internal class XWingPayloadException(message: String) : IllegalArgumentException(message)

/**
 * Throws [XWingPayloadException] (mapped to `INVALID_INPUT`) unless [payload]
 * is long enough to be an HPKE payload for an X-Wing key: the 1120-byte
 * encapsulated key, then the ciphertext and its 16-byte tag. Checked before
 * any prompt.
 */
internal fun requireXWingPayload(payload: ByteArray) {
    if (payload.size < HpkeXWing.MINIMUM_PAYLOAD_BYTES) {
        throw XWingPayloadException(
            "Invalid X-Wing payload: too short (${payload.size} bytes, at least ${HpkeXWing.MINIMUM_PAYLOAD_BYTES})"
        )
    }
}

internal enum class XWingState { ABSENT, LEGACY, RECOVERABLE, BOUND }

internal fun xWingState(
    wrap: Boolean,
    legacyWrap: Boolean,
    file: Boolean,
    legacyFile: Boolean,
    binding: Boolean,
    hasSigner: () -> Boolean
): XWingState {
    if (!wrap && !legacyWrap && !file && !legacyFile && !binding) return XWingState.ABSENT
    if (!hasSigner() || wrap == legacyWrap) throw InvalidXWingKey()
    // A v2 file beside the original is possible after an interrupted upgrade.
    if (legacyWrap && legacyFile && !binding) return XWingState.LEGACY
    // Older builds could persist the marker before the rename reached disk.
    // A present v2 record must always pass verification, even beside a v1.
    if (legacyWrap && legacyFile && !file) return XWingState.RECOVERABLE
    if (!file || !binding || (wrap && legacyFile)) throw InvalidXWingKey()
    return XWingState.BOUND
}

package com.visionflutter.biometric_signature

import java.security.MessageDigest
import java.security.PublicKey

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

private const val DEFAULT_X_WING_WRAP_KEY_ALIAS = "biometric_xwing_key"
private const val DEFAULT_X_WING_RECORD_FILENAME = "biometric_xwing.bin"

/** Prefix of the keystore aliases of named X-Wing wrap keys. */
internal const val X_WING_WRAP_KEY_ALIAS_PREFIX = "biometric_xwing_key_"

/** Prefix of every X-Wing record file. */
internal const val X_WING_RECORD_FILE_PREFIX = "biometric_xwing"

/** The keystore alias of the AES key that unseals [userAlias]'s X-Wing seed. */
internal fun xWingWrapKeyAlias(userAlias: String?): String =
    if (userAlias == null) DEFAULT_X_WING_WRAP_KEY_ALIAS else "$X_WING_WRAP_KEY_ALIAS_PREFIX$userAlias"

/** Whether [keystoreAlias] is the alias of an X-Wing wrap key. */
internal fun isXWingWrapKeyAlias(keystoreAlias: String): Boolean =
    keystoreAlias == DEFAULT_X_WING_WRAP_KEY_ALIAS || keystoreAlias.startsWith(X_WING_WRAP_KEY_ALIAS_PREFIX)

/** The file, in the no-backup directory, that holds [userAlias]'s X-Wing record. */
internal fun xWingRecordFilename(userAlias: String?): String =
    if (userAlias == null) DEFAULT_X_WING_RECORD_FILENAME else "${X_WING_RECORD_FILE_PREFIX}_$userAlias.bin"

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
        private const val ENCODED_BYTES = HEADER_BYTES + X_WING_PUBLIC_KEY_BYTES + IV_BYTES + SEALED_SEED_BYTES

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

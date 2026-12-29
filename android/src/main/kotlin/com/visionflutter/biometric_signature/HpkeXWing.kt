package com.visionflutter.biometric_signature

import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * HPKE (RFC 9180) as an X-Wing decryption key uses it: base mode, one message
 * per encapsulation, with the X-Wing KEM (`0x647a`), HKDF-SHA256 (`0x0001`)
 * and AES-256-GCM (`0x0002`).
 *
 * A payload is the KEM's encapsulated key (1120 bytes) followed by the AEAD
 * ciphertext, which ends with its 16-byte tag; there is no associated data.
 * This object is everything after the KEM: it turns the shared secret the
 * X-Wing decapsulation produced into the AEAD key and nonce, and opens the
 * ciphertext. The primitives are the platform's (HMAC-SHA256 and AES-GCM), so
 * nothing here touches the Android framework and JVM unit tests cover it.
 */
internal object HpkeXWing {
    const val KEM_ID = 0x647a
    const val KDF_ID = 0x0001
    const val AEAD_ID = 0x0002

    /** The AEAD tag that ends every payload. */
    const val TAG_BYTES = 16

    /** The shortest payload there is: an encapsulated key and the tag of an empty plaintext. */
    const val MINIMUM_PAYLOAD_BYTES = X_WING_CIPHERTEXT_BYTES + TAG_BYTES

    private const val HASH_BYTES = 32
    private const val KEY_BYTES = 32
    private const val NONCE_BYTES = 12
    private const val MODE_BASE: Byte = 0

    /** What the key schedule derives. The caller clears both with [wipe]. */
    class Keys(val key: ByteArray, val baseNonce: ByteArray) {
        fun wipe() {
            key.fill(0)
            baseNonce.fill(0)
        }
    }

    /**
     * HPKE's `KeySchedule` (RFC 9180, section 5.1) in base mode: the AEAD key
     * and the nonce of the first message, from the KEM's [sharedSecret] and
     * the application's [info]. The three identifiers go into every
     * derivation, so two suites never share keys; they are parameters only so
     * that tests can run published vectors of other suites.
     */
    fun keySchedule(
        sharedSecret: ByteArray,
        info: ByteArray,
        kemId: Int = KEM_ID,
        kdfId: Int = KDF_ID,
        aeadId: Int = AEAD_ID
    ): Keys {
        val suiteId = "HPKE".toByteArray(Charsets.US_ASCII) + uint16(kemId) + uint16(kdfId) + uint16(aeadId)
        val empty = ByteArray(0)
        // Base mode: no pre-shared key, so both of its inputs are empty.
        val context = byteArrayOf(MODE_BASE) +
            labeledExtract(suiteId, empty, "psk_id_hash", empty) +
            labeledExtract(suiteId, empty, "info_hash", info)
        val secret = labeledExtract(suiteId, sharedSecret, "secret", empty)
        try {
            return Keys(
                key = labeledExpand(suiteId, secret, "key", context, KEY_BYTES),
                baseNonce = labeledExpand(suiteId, secret, "base_nonce", context, NONCE_BYTES)
            )
        } finally {
            secret.fill(0)
        }
    }

    /**
     * Opens the AEAD part of [payload] (everything after the encapsulated
     * key) with the keys [sharedSecret] and [info] derive, and returns the
     * plaintext. The caller owns and clears [sharedSecret].
     *
     * @throws XWingPayloadException if the ciphertext doesn't authenticate:
     *   it wasn't sealed to this key with this `info`, or was modified.
     */
    fun open(sharedSecret: ByteArray, info: ByteArray, payload: ByteArray): ByteArray {
        requireXWingPayload(payload)
        val keys = keySchedule(sharedSecret, info)
        try {
            // The first (and only) message of a context: sequence number 0, so
            // the nonce is the base nonce itself.
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(keys.key, "AES"),
                GCMParameterSpec(TAG_BYTES * 8, keys.baseNonce)
            )
            return cipher.doFinal(payload, X_WING_CIPHERTEXT_BYTES, payload.size - X_WING_CIPHERTEXT_BYTES)
        } catch (e: AEADBadTagException) {
            throw XWingPayloadException(
                "The payload could not be decrypted: it was not sealed to this key with this info, or it was modified"
            )
        } finally {
            keys.wipe()
        }
    }

    private fun uint16(value: Int): ByteArray = byteArrayOf((value shr 8).toByte(), value.toByte())

    private fun labeledExtract(suiteId: ByteArray, salt: ByteArray, label: String, ikm: ByteArray): ByteArray {
        val labeledIkm = "HPKE-v1".toByteArray(Charsets.US_ASCII) + suiteId + label.toByteArray(Charsets.US_ASCII) + ikm
        return try {
            hkdfExtract(salt, labeledIkm)
        } finally {
            labeledIkm.fill(0)
        }
    }

    private fun labeledExpand(suiteId: ByteArray, prk: ByteArray, label: String, context: ByteArray, length: Int): ByteArray {
        val labeledInfo = uint16(length) + "HPKE-v1".toByteArray(Charsets.US_ASCII) + suiteId +
            label.toByteArray(Charsets.US_ASCII) + context
        return try {
            hkdfExpand(prk, labeledInfo, length)
        } finally {
            labeledInfo.fill(0)
        }
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    /**
     * HKDF-Extract (RFC 5869). An empty salt stands for a string of zeros as
     * long as the hash, as the RFC defines it: spelled out because
     * `SecretKeySpec` refuses an empty key.
     */
    private fun hkdfExtract(salt: ByteArray, ikm: ByteArray): ByteArray =
        hmacSha256(if (salt.isEmpty()) ByteArray(HASH_BYTES) else salt, ikm)

    /** HKDF-Expand (RFC 5869). */
    private fun hkdfExpand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        val out = ByteArray(length)
        var block = ByteArray(0)
        var filled = 0
        var counter = 1
        try {
            while (filled < length) {
                val input = block + info + byteArrayOf(counter.toByte())
                val next = try {
                    hmacSha256(prk, input)
                } finally {
                    input.fill(0)
                }
                block.fill(0)
                block = next
                val take = minOf(block.size, length - filled)
                System.arraycopy(block, 0, out, filled, take)
                filled += take
                counter++
            }
            return out
        } catch (e: Throwable) {
            out.fill(0)
            throw e
        } finally {
            block.fill(0)
        }
    }
}

package com.visionflutter.biometric_signature

import android.os.Build
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.KeyProtection
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Where X-Wing decryption keys (`DecryptionAlgorithm.xWing`) live on Android.
 *
 * No keystore holds X-Wing keys, so the key is a 32-byte seed used in app
 * memory. At rest it is an [XWingRecord] in the no-backup directory: the
 * public key in the clear, and the seed sealed with AES-256-GCM under a key
 * that only the keystore holds and that asks for the same user authentication
 * as the alias's signing key. Nothing protecting the seed is public-key
 * cryptography.
 *
 * A key exists only if both halves do: the record and the keystore key that
 * unseals it. Half a key, left by an interrupted create or by a restore that
 * brought back one part, reads as no key, and the next create or delete for
 * the alias removes it.
 */
internal class XWingKeyStore(private val fileIO: FileIOHelper) {

    /**
     * Creates an X-Wing key for [keyAlias] and returns its record. Call
     * [delete] first: this adds to the alias, it doesn't replace what is
     * there.
     *
     * The seed is sealed here, in app code, under a fresh AES-256 key, and
     * that key is then imported into the keystore for decryption only. So:
     * - creating the key needs no prompt. A keystore-generated AES key would
     *   need one, to authorise the encryption;
     * - once this returns, the only way back to the seed is a keystore
     *   decryption, behind a prompt if the key requires authentication.
     *
     * A failure leaves nothing behind for the alias.
     *
     * @throws XWingUnavailableException without a usable native library.
     */
    fun create(
        keyAlias: String?,
        useDeviceCredentials: Boolean,
        invalidateOnEnrollment: Boolean,
        requireAuthentication: Boolean
    ): XWingRecord {
        val random = SecureRandom()
        val seed = ByteArray(X_WING_SEED_BYTES).also(random::nextBytes)
        val wrapKey = ByteArray(WRAP_KEY_BYTES).also(random::nextBytes)
        try {
            val publicKey = XWingNative.publicKey(seed)
            val iv = ByteArray(XWingRecord.IV_BYTES).also(random::nextBytes)
            // The platform's software AES: the key isn't in the keystore yet.
            val cipher = Cipher.getInstance(AES_GCM)
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(wrapKey, KeyProperties.KEY_ALGORITHM_AES),
                GCMParameterSpec(TAG_BITS, iv)
            )
            cipher.updateAAD(XWingRecord.associatedData(publicKey))
            val record = XWingRecord(publicKey, iv, cipher.doFinal(seed))

            val protection = KeyProtection.Builder(KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUserAuthenticationRequired(requireAuthentication)
            if (requireAuthentication) {
                configurePerOperationAuth(protection, useDeviceCredentials)
                configureInvalidation(protection, invalidateOnEnrollment)
            }
            keyStore().setEntry(
                xWingWrapKeyAlias(keyAlias),
                KeyStore.SecretKeyEntry(SecretKeySpec(wrapKey, KeyProperties.KEY_ALGORITHM_AES)),
                protection.build()
            )
            // The key first, the record second: a crash in between leaves a
            // wrap key with no record, which reads as no key at all.
            fileIO.writeNoBackupFileAtomic(xWingRecordFilename(keyAlias), record.encode())
            return record
        } catch (e: Exception) {
            delete(keyAlias)
            throw e
        } finally {
            seed.fill(0)
            wrapKey.fill(0)
        }
    }

    /** The X-Wing key stored for [keyAlias], or null. Never prompts. */
    fun load(keyAlias: String?): XWingRecord? {
        val bytes = try {
            fileIO.readNoBackupFileIfExists(xWingRecordFilename(keyAlias))
        } catch (e: Exception) {
            null
        } ?: return null
        val record = XWingRecord.decode(bytes) ?: return null
        return if (wrapKey(keyAlias) != null) record else null
    }

    /** The keystore key that unseals the seed of [keyAlias]'s X-Wing key, if there is one. */
    private fun wrapKey(keyAlias: String?): SecretKey? = try {
        keyStore().getKey(xWingWrapKeyAlias(keyAlias), null) as? SecretKey
    } catch (e: Exception) {
        null
    }

    /**
     * Whether decrypting with [keyAlias]'s X-Wing key needs the user to
     * authenticate. True (the safe answer) if the key's metadata can't be
     * read.
     */
    fun isUserAuthenticationRequired(keyAlias: String?): Boolean {
        val key = wrapKey(keyAlias) ?: return true
        return try {
            val info = SecretKeyFactory.getInstance(key.algorithm, Constants.KEYSTORE_PROVIDER)
                .getKeySpec(key, android.security.keystore.KeyInfo::class.java) as android.security.keystore.KeyInfo
            info.isUserAuthenticationRequired
        } catch (e: Exception) {
            true
        }
    }

    /**
     * Whether [keyAlias]'s X-Wing key can still be used, i.e. its wrap key
     * hasn't been invalidated by a biometric enrollment change. Unseals
     * nothing: the keystore operation is begun to see whether the key is
     * accepted, then ended without the ciphertext, which also frees its slot.
     */
    fun isUsable(keyAlias: String?, record: XWingRecord): Boolean {
        val key = wrapKey(keyAlias) ?: return false
        val cipher = try {
            Cipher.getInstance(AES_GCM).apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, record.iv))
            }
        } catch (e: Exception) {
            // KeyPermanentlyInvalidatedException among them.
            return false
        }
        try {
            cipher.doFinal()
        } catch (_: Exception) {
            // Expected: there is no tag to check, or no authentication for it.
        }
        return true
    }

    /**
     * The cipher that unseals [record]'s seed, begun but not yet fed
     * anything: what the biometric prompt authorises as its `CryptoObject`.
     *
     * @throws KeyNotFoundException if the wrap key is gone.
     * @throws KeyPermanentlyInvalidatedException if a biometric enrollment
     *   change invalidated it.
     */
    fun prepareUnseal(keyAlias: String?, record: XWingRecord): Cipher {
        val key = wrapKey(keyAlias) ?: throw KeyNotFoundException("Decryption key not found")
        return Cipher.getInstance(AES_GCM).apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, record.iv))
        }
    }

    /**
     * Opens an HPKE [payload] sealed to [record]'s public key: unseals the
     * seed with [unsealCipher] (from [prepareUnseal], authorised by the user
     * if the key requires it), decapsulates, and opens the ciphertext with
     * the keys HPKE derives from the shared secret and [info].
     *
     * The seed and the shared secret exist in this process for the length of
     * this call and are cleared before it returns. That is best effort on a
     * garbage-collected heap, and the window is what a keystore key wouldn't
     * have.
     *
     * @throws XWingPayloadException (`INVALID_INPUT`) if the payload wasn't
     *   sealed to this key with this [info], or was modified.
     * @throws KeyPermanentlyInvalidatedException if the record no longer
     *   unseals.
     * @throws XWingUnavailableException without a usable native library.
     */
    fun open(record: XWingRecord, unsealCipher: Cipher, payload: ByteArray, info: ByteArray): ByteArray {
        requireXWingPayload(payload)
        var seed: ByteArray? = null
        var sharedSecret: ByteArray? = null
        try {
            seed = try {
                // Only now: an authentication-bound key accepts no data before
                // the user has authenticated.
                unsealCipher.updateAAD(record.associatedData)
                unsealCipher.doFinal(record.sealedSeed)
            } catch (e: AEADBadTagException) {
                // The record doesn't belong to this wrap key any more: as
                // unusable as an invalidated key, and reported as one.
                throw KeyPermanentlyInvalidatedException("The X-Wing key record no longer unseals")
            }
            sharedSecret = XWingNative.decapsulate(
                seed,
                record.rawPublicKey,
                payload.copyOfRange(0, X_WING_CIPHERTEXT_BYTES)
            )
            return HpkeXWing.open(sharedSecret, info, payload)
        } finally {
            seed?.fill(0)
            sharedSecret?.fill(0)
        }
    }

    /** Deletes [keyAlias]'s X-Wing key, whole or half. */
    fun delete(keyAlias: String?) {
        runCatching { keyStore().deleteEntry(xWingWrapKeyAlias(keyAlias)) }
        runCatching { fileIO.deleteNoBackupFile(xWingRecordFilename(keyAlias)) }
    }

    /** Deletes the X-Wing keys of every alias. */
    fun deleteAll() {
        runCatching {
            val keyStore = keyStore()
            keyStore.aliases().toList().filter(::isXWingWrapKeyAlias).forEach { alias ->
                runCatching { keyStore.deleteEntry(alias) }
            }
        }
        runCatching { fileIO.deleteNoBackupFilesWithPrefix(X_WING_RECORD_FILE_PREFIX) }
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(Constants.KEYSTORE_PROVIDER).apply { load(null) }

    // As KeyManager configures its keystore-generated keys.
    private fun configurePerOperationAuth(builder: KeyProtection.Builder, useDeviceCredentials: Boolean) {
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
    }

    /** The setter is always called: the keystore's own default is `true`. */
    private fun configureInvalidation(builder: KeyProtection.Builder, invalidateOnEnrollment: Boolean) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            builder.setInvalidatedByBiometricEnrollment(invalidateOnEnrollment)
        }
    }

    private companion object {
        const val AES_GCM = "AES/GCM/NoPadding"
        const val TAG_BITS = 128
        const val WRAP_KEY_BYTES = 32
    }
}

package com.visionflutter.biometric_signature

import android.os.Build
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.KeyProtection
import java.security.KeyStore
import java.security.PublicKey
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

// Keep the same key handle throughout a prompted operation.
internal class StoredXWingKey(
    val alias: String?,
    val record: XWingRecord,
    val wrapKey: SecretKey,
    val legacySigner: ByteArray? = null,
    val recoveryBinding: SecretKey? = null
)

/**
 * X-Wing uses a software seed, sealed in the no-backup directory under a
 * decrypt-only AES key imported into AndroidKeyStore. An independent Keystore
 * HMAC authenticates the entire record and its signer without prompting.
 * The AES key alone authorizes access to the seed.
 */
internal class XWingKeyStore(private val fileIO: FileIOHelper) {

    /** The caller holds the lifecycle lock and handles rollback after [replace] starts. */
    fun create(
        keyAlias: String?,
        useDeviceCredentials: Boolean,
        invalidateOnEnrollment: Boolean,
        requireAuthentication: Boolean,
        replace: () -> Unit,
        generateSigner: () -> GeneratedKey
    ): Pair<GeneratedKey, XWingRecord> {
        val random = SecureRandom()
        val wrapKey = ByteArray(WRAP_KEY_BYTES).also(random::nextBytes)
        try {
            val record = sealSeed(random, wrapKey)
            val protection = KeyProtection.Builder(KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUserAuthenticationRequired(requireAuthentication)
            if (requireAuthentication) {
                configurePerOperationAuth(protection, useDeviceCredentials)
                configureInvalidation(protection, invalidateOnEnrollment)
            }
            val policy = protection.build()
            lateinit var generated: GeneratedKey
            commitRecord(keyAlias, record) {
                replace()
                // The distinct v2 wrap alias is durable evidence of X-Wing
                // intent even if the process stops before the HMAC is stored.
                keyStore().setEntry(
                    xWingWrapKeyAlias(keyAlias),
                    KeyStore.SecretKeyEntry(SecretKeySpec(wrapKey, KeyProperties.KEY_ALGORITHM_AES)),
                    policy
                )
                wrapKey.fill(0)
                generated = generateSigner()
                generated.keyPair.public.encoded
            }
            // Read back the persisted signer and verify the Keystore can
            // reproduce the new tag before publishing either public key.
            val signer = keyStore().getCertificate(Constants.biometricKeyAlias(keyAlias))?.publicKey
            val stored = load(keyAlias, signer) ?: throw InvalidXWingKey()
            if (!record.encode().contentEquals(stored.record.encode())) throw InvalidXWingKey()
            return generated to record
        } finally {
            wrapKey.fill(0)
        }
    }

    private fun sealSeed(random: SecureRandom, wrapKey: ByteArray): XWingRecord {
        val seed = ByteArray(X_WING_SEED_BYTES).also(random::nextBytes)
        try {
            val publicKey = XWingNative.publicKey(seed)
            val iv = ByteArray(XWingRecord.IV_BYTES).also(random::nextBytes)
            val cipher = Cipher.getInstance(AES_GCM)
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(wrapKey, KeyProperties.KEY_ALGORITHM_AES),
                GCMParameterSpec(TAG_BITS, iv)
            )
            cipher.updateAAD(XWingRecord.associatedData(publicKey))
            return XWingRecord(publicKey, iv, cipher.doFinal(seed))
        } finally {
            seed.fill(0)
        }
    }

    // Commit the marker last. During migration a crash before this step
    // leaves the original dev.1/dev.2 file and AES entry usable, so the next
    // successful open can retry. Sync the alias before changing any keys.
    private fun commitRecord(alias: String?, record: XWingRecord, signer: () -> ByteArray) {
        val bytes = ByteArray(32).also(SecureRandom()::nextBytes)
        try {
            val key = SecretKeySpec(bytes, KeyProperties.KEY_ALGORITHM_HMAC_SHA256)
            val protection = KeyProtection.Builder(KeyProperties.PURPOSE_SIGN)
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build()
            fileIO.stageXWingRecord(xWingRecordFilename(alias), record) {
                fileIO.writeXWingIndex(alias)
                record.bindingTag(key, alias, signer())
            }
            keyStore().setEntry(xWingBindingAlias(alias), KeyStore.SecretKeyEntry(key), protection)
        } finally {
            bytes.fill(0)
        }
    }

    /** Includes interrupted creations, orphaned records and legacy keys. */
    fun exists(alias: String?): Boolean = lookup {
        val store = keyStore()
        fileIO.hasNoBackupFile(xWingRecordFilename(alias)) ||
            legacyXWingRecordFilename(alias)?.let(fileIO::hasNoBackupFile) == true ||
            store.containsAlias(xWingWrapKeyAlias(alias)) ||
            store.containsAlias(xWingBindingAlias(alias)) ||
            store.containsAlias(legacyXWingWrapKeyAlias(alias))
    }

    /**
     * Null is reserved for aliases with no evidence of X-Wing. Corrupt or
     * incomplete pairs must never be routed to a classical algorithm.
     */
    fun load(alias: String?): StoredXWingKey? = lookup {
        val store = keyStore()
        load(alias, store) { store.getCertificate(Constants.biometricKeyAlias(alias))?.publicKey }
    }

    fun load(alias: String?, signer: PublicKey?): StoredXWingKey? = lookup {
        load(alias, keyStore()) { signer }
    }

    private fun load(alias: String?, store: KeyStore, readSigner: () -> PublicKey?): StoredXWingKey? {
        val file = xWingRecordFilename(alias)
        val legacyFile = legacyXWingRecordFilename(alias)
        val hasLegacyFile = legacyFile != null && fileIO.hasNoBackupFile(legacyFile)
        val hasFile = fileIO.hasNoBackupFile(file)
        val hasWrap = store.containsAlias(xWingWrapKeyAlias(alias))
        val hasLegacyWrap = store.containsAlias(legacyXWingWrapKeyAlias(alias))
        val hasBinding = store.containsAlias(xWingBindingAlias(alias))
        if (hasFile || hasWrap || hasBinding) fileIO.backfillXWingIndex(alias)
        val signer by lazy(readSigner)
        val state = xWingState(hasWrap, hasLegacyWrap, hasFile, hasLegacyFile, hasBinding) { signer != null }
        if (state == XWingState.ABSENT) return null
        val signerBytes = signer?.encoded ?: throw InvalidXWingKey()
        val wrapAlias = if (hasWrap) xWingWrapKeyAlias(alias) else legacyXWingWrapKeyAlias(alias)
        val wrap = store.getKey(wrapAlias, null) as? SecretKey ?: throw InvalidXWingKey()
        if (state == XWingState.LEGACY || state == XWingState.RECOVERABLE) {
            val record = XWingRecord.decode(fileIO.readXWingFile(legacyFile!!)) ?: throw InvalidXWingKey()
            val binding = if (state == XWingState.RECOVERABLE) {
                store.getKey(xWingBindingAlias(alias), null) as? SecretKey ?: throw InvalidXWingKey()
            } else null
            return StoredXWingKey(alias, record, wrap, signerBytes, binding)
        }
        val binding = store.getKey(xWingBindingAlias(alias), null) as? SecretKey ?: throw InvalidXWingKey()
        val record = verifiedXWingRecord(fileIO.readXWingFile(file), binding, alias, signerBytes)
        return StoredXWingKey(alias, record, wrap)
    }

    private inline fun <T> lookup(read: () -> T): T = try {
        read()
    } catch (e: InvalidXWingKey) {
        throw e
    } catch (e: Exception) {
        if (isPermanentKeyFailure(e)) throw InvalidXWingKey()
        // An I/O or Keystore outage is not evidence that the key is gone.
        throw XWingAccessException(e)
    }

    /**
     * Whether decrypting with the X-Wing key needs the user to
     * authenticate. True (the safe answer) if the key's metadata can't be
     * read.
     */
    fun isUserAuthenticationRequired(key: SecretKey): Boolean {
        return try {
            val info = SecretKeyFactory.getInstance(key.algorithm, Constants.KEYSTORE_PROVIDER)
                .getKeySpec(key, android.security.keystore.KeyInfo::class.java) as android.security.keystore.KeyInfo
            info.isUserAuthenticationRequired
        } catch (e: Exception) {
            true
        }
    }

    /**
     * Begin a Keystore operation to probe the wrapping key. Propagate
     * initialization errors so the caller can distinguish invalidation
     * from a provider failure. End without ciphertext to release the slot.
     */
    fun probeAndRelease(stored: StoredXWingKey) {
        val cipher = prepareUnseal(stored)
        try {
            cipher.doFinal()
        } catch (e: Exception) {
            if (isPermanentKeyFailure(e)) throw e
            // Expected: there is no tag to check, or no authentication for it.
        }
    }

    /**
     * The cipher that unseals the stored seed, begun but not yet fed
     * anything: what the biometric prompt authorises as its `CryptoObject`.
     *
     * @throws KeyPermanentlyInvalidatedException if a biometric enrollment
     *   change invalidated it.
     */
    fun prepareUnseal(stored: StoredXWingKey): Cipher {
        return Cipher.getInstance(AES_GCM).apply {
            init(Cipher.DECRYPT_MODE, stored.wrapKey, GCMParameterSpec(TAG_BITS, stored.record.iv))
        }
    }

    /**
     * Opens an HPKE [payload] sealed to the stored public key: unseals the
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
    fun open(stored: StoredXWingKey, unsealCipher: Cipher, payload: ByteArray, info: ByteArray): ByteArray {
        val record = stored.record
        requireXWingPayload(payload)
        var seed: ByteArray? = null
        var sharedSecret: ByteArray? = null
        val plaintext = try {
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
            HpkeXWing.open(sharedSecret, info, payload)
        } finally {
            seed?.fill(0)
            sharedSecret?.fill(0)
        }
        stored.legacySigner?.let { signer -> upgradeLegacy(stored, signer) }
        return plaintext
    }

    private fun upgradeLegacy(stored: StoredXWingKey, signer: ByteArray) {
        try {
            val binding = stored.recoveryBinding
            if (binding == null) {
                commitRecord(stored.alias, stored.record) { signer }
            } else {
                // The old rename was lost. Reuse the surviving binding only
                // after both the GCM record and the HPKE message verified.
                fileIO.writeXWingIndex(stored.alias)
                fileIO.stageXWingRecord(xWingRecordFilename(stored.alias), stored.record) {
                    stored.record.bindingTag(binding, stored.alias, signer)
                }
            }
            legacyXWingRecordFilename(stored.alias)?.let { fileIO.deleteNoBackupFile(it) }
        } catch (_: Exception) {
            // Opportunistic migration only. Never discard a successfully
            // decrypted payload because the device cannot persist an upgrade.
        }
    }

    fun delete(alias: String?, staging: Boolean) {
        val store = keyStore()
        store.deleteIfPresent(xWingWrapKeyAlias(alias))
        store.deleteIfPresent(legacyXWingWrapKeyAlias(alias))
        fileIO.deleteNoBackupFile(xWingRecordFilename(alias), includeTemporary = !staging)
        legacyXWingRecordFilename(alias)?.let { fileIO.deleteNoBackupFile(it) }
        store.deleteIfPresent(xWingBindingAlias(alias))
        if (!staging) fileIO.deleteNoBackupFile(xWingIndexFilename(alias))
    }

    fun deleteAll() {
        val store = keyStore()
        store.aliases().toList().filter(::isXWingKeyAlias).forEach(store::deleteIfPresent)
        fileIO.deleteXWingFiles()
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

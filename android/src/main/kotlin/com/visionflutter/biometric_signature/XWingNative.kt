package com.visionflutter.biometric_signature

/** Thrown when an X-Wing key is used in a build whose native library is missing or broken. */
internal class XWingUnavailableException : Exception(X_WING_UNSUPPORTED_MESSAGE)

/**
 * X-Wing in native code: the plugin's C core (mlkem-native and TweetNaCl's
 * X25519, see `src/main/cpp`), which Android has no platform counterpart for.
 *
 * The library is loaded on first use, never at plugin registration, so an
 * app that doesn't use X-Wing keys never maps it. A library that is absent
 * (the app did not enable `biometricSignature.xwing`, or left out this device's
 * ABI) or that fails its own known-answer test makes [isAvailable] false; it
 * doesn't crash anything.
 *
 * Every function takes the 32-byte seed and never keeps it: the native side
 * copies it to its own stack and wipes that before returning. The array
 * passed in stays the caller's to clear.
 */
internal object XWingNative {
    private const val LIBRARY = "biometric_signature_xwing"

    // Return values of bsig_xwing.h.
    private const val OK = 0
    private const val ERR_KEY_MISMATCH = -2

    /**
     * Whether the native library is part of this app, loads on this device
     * and computes the right answers. Decided once per process. The first
     * call loads the library and runs its self-test (a few milliseconds), so
     * make it off the main thread.
     */
    val isAvailable: Boolean by lazy {
        try {
            System.loadLibrary(LIBRARY)
            nativeSelfTest() == OK
        } catch (e: LinkageError) {
            // UnsatisfiedLinkError: the library isn't there, or isn't the one
            // this class was built with.
            false
        } catch (e: SecurityException) {
            false
        }
    }

    /**
     * The raw public key (1216 bytes) of the key pair [seed] expands to.
     *
     * @throws XWingUnavailableException without a usable native library.
     */
    fun publicKey(seed: ByteArray): ByteArray {
        require(seed.size == X_WING_SEED_BYTES) { "An X-Wing seed has $X_WING_SEED_BYTES bytes" }
        if (!isAvailable) throw XWingUnavailableException()
        return nativePublicKey(seed) ?: throw IllegalStateException("The X-Wing library derived no public key")
    }

    /**
     * The shared secret that the KEM ciphertext [ciphertext] (1120 bytes)
     * carries for the key pair [seed] expands to, which must be the one
     * [expectedPublicKey] belongs to. The caller clears the result.
     *
     * A ciphertext made for another key is not an error here: as X-Wing
     * defines, it yields a different secret, and the payload then fails to
     * authenticate.
     *
     * @throws XWingUnavailableException without a usable native library.
     * @throws IllegalStateException if the seed doesn't belong to
     *   [expectedPublicKey], or the library failed.
     */
    fun decapsulate(seed: ByteArray, expectedPublicKey: ByteArray, ciphertext: ByteArray): ByteArray {
        require(seed.size == X_WING_SEED_BYTES) { "An X-Wing seed has $X_WING_SEED_BYTES bytes" }
        require(expectedPublicKey.size == X_WING_PUBLIC_KEY_BYTES) {
            "An X-Wing public key has $X_WING_PUBLIC_KEY_BYTES bytes"
        }
        require(ciphertext.size == X_WING_CIPHERTEXT_BYTES) {
            "An X-Wing ciphertext has $X_WING_CIPHERTEXT_BYTES bytes"
        }
        if (!isAvailable) throw XWingUnavailableException()
        val sharedSecret = ByteArray(X_WING_SHARED_SECRET_BYTES)
        val status = try {
            nativeDecapsulate(seed, expectedPublicKey, ciphertext, sharedSecret)
        } catch (e: Throwable) {
            sharedSecret.fill(0)
            throw e
        }
        return when (status) {
            OK -> sharedSecret
            ERR_KEY_MISMATCH -> {
                sharedSecret.fill(0)
                throw IllegalStateException("The stored X-Wing seed does not belong to the stored public key")
            }
            else -> {
                sharedSecret.fill(0)
                throw IllegalStateException("The X-Wing library failed ($status)")
            }
        }
    }

    @JvmStatic
    private external fun nativePublicKey(seed: ByteArray): ByteArray?

    @JvmStatic
    private external fun nativeDecapsulate(
        seed: ByteArray,
        expectedPublicKey: ByteArray,
        ciphertext: ByteArray,
        sharedSecret: ByteArray
    ): Int

    @JvmStatic
    private external fun nativeSelfTest(): Int
}

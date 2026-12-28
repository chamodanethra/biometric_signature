/*
 * The JNI side of XWingNative.kt: the plugin's X-Wing core, for Android.
 *
 * This is the only file CMake compiles. It includes the core (bsig_xwing.c
 * from the iOS source tree, which in turn includes mlkem-native and the
 * X25519 code), so everything is one translation unit and the library exports
 * only the functions below.
 *
 * The seed arrives as a Java byte array. It is copied into a buffer on this
 * thread's stack with GetByteArrayRegion, used, and wiped. The Java array
 * stays the caller's to clear, and nothing here asks the VM for a pointer to
 * it (GetByteArrayElements and GetPrimitiveArrayCritical may hand out a copy
 * that this code couldn't wipe).
 */

#include <jni.h>

#include "bsig_xwing.c"

/* A new Java byte array holding `length` bytes, or NULL (with a pending
 * OutOfMemoryError). */
static jbyteArray bsig_jni_bytes(JNIEnv *env, const uint8_t *bytes,
                                 jsize length) {
  jbyteArray array = (*env)->NewByteArray(env, length);
  if (array != NULL) {
    (*env)->SetByteArrayRegion(env, array, 0, length, (const jbyte *)bytes);
    if ((*env)->ExceptionCheck(env)) {
      return NULL;
    }
  }
  return array;
}

/* Whether `array` is a Java byte array of exactly `length` bytes. */
static int bsig_jni_has_length(JNIEnv *env, jbyteArray array, jsize length) {
  return array != NULL && (*env)->GetArrayLength(env, array) == length;
}

/*
 * XWingNative.nativePublicKey(seed: ByteArray): ByteArray?
 *
 * The public key for a 32-byte seed, or null if the arguments are malformed
 * or the library failed.
 */
JNIEXPORT jbyteArray JNICALL
Java_com_visionflutter_biometric_1signature_XWingNative_nativePublicKey(
    JNIEnv *env, jclass clazz, jbyteArray seed) {
  uint8_t seed_bytes[BSIG_XWING_SEED_BYTES];
  uint8_t public_key[BSIG_XWING_PUBLIC_KEY_BYTES];
  jbyteArray result = NULL;
  (void)clazz;

  if (!bsig_jni_has_length(env, seed, BSIG_XWING_SEED_BYTES)) {
    return NULL;
  }
  (*env)->GetByteArrayRegion(env, seed, 0, BSIG_XWING_SEED_BYTES,
                             (jbyte *)seed_bytes);
  if ((*env)->ExceptionCheck(env)) {
    bsig_wipe(seed_bytes, sizeof(seed_bytes));
    return NULL;
  }
  if (bsig_xwing_public_key(seed_bytes, public_key) == BSIG_XWING_OK) {
    result = bsig_jni_bytes(env, public_key, BSIG_XWING_PUBLIC_KEY_BYTES);
  }
  bsig_wipe(seed_bytes, sizeof(seed_bytes));
  return result;
}

/*
 * XWingNative.nativeDecapsulate(seed, expectedPublicKey, ciphertext,
 * sharedSecret): Int
 *
 * Writes the 32-byte shared secret into `sharedSecret` and returns
 * BSIG_XWING_OK, or returns one of the BSIG_XWING_ERR_* values and leaves
 * `sharedSecret` zeroed. Malformed arguments are BSIG_XWING_ERR_INTERNAL: the
 * Kotlin side checks lengths before it calls.
 */
JNIEXPORT jint JNICALL
Java_com_visionflutter_biometric_1signature_XWingNative_nativeDecapsulate(
    JNIEnv *env, jclass clazz, jbyteArray seed, jbyteArray expected_public_key,
    jbyteArray ciphertext, jbyteArray shared_secret) {
  uint8_t seed_bytes[BSIG_XWING_SEED_BYTES];
  uint8_t public_key[BSIG_XWING_PUBLIC_KEY_BYTES];
  uint8_t ciphertext_bytes[BSIG_XWING_CIPHERTEXT_BYTES];
  uint8_t secret[BSIG_XWING_SHARED_SECRET_BYTES];
  jint result;
  (void)clazz;

  if (!bsig_jni_has_length(env, seed, BSIG_XWING_SEED_BYTES) ||
      !bsig_jni_has_length(env, expected_public_key,
                           BSIG_XWING_PUBLIC_KEY_BYTES) ||
      !bsig_jni_has_length(env, ciphertext, BSIG_XWING_CIPHERTEXT_BYTES) ||
      !bsig_jni_has_length(env, shared_secret,
                           BSIG_XWING_SHARED_SECRET_BYTES)) {
    return BSIG_XWING_ERR_INTERNAL;
  }
  (*env)->GetByteArrayRegion(env, seed, 0, BSIG_XWING_SEED_BYTES,
                             (jbyte *)seed_bytes);
  if ((*env)->ExceptionCheck(env)) {
    bsig_wipe(seed_bytes, sizeof(seed_bytes));
    return BSIG_XWING_ERR_INTERNAL;
  }
  (*env)->GetByteArrayRegion(env, expected_public_key, 0,
                             BSIG_XWING_PUBLIC_KEY_BYTES, (jbyte *)public_key);
  if ((*env)->ExceptionCheck(env)) {
    bsig_wipe(seed_bytes, sizeof(seed_bytes));
    return BSIG_XWING_ERR_INTERNAL;
  }
  (*env)->GetByteArrayRegion(env, ciphertext, 0, BSIG_XWING_CIPHERTEXT_BYTES,
                             (jbyte *)ciphertext_bytes);
  if ((*env)->ExceptionCheck(env)) {
    bsig_wipe(seed_bytes, sizeof(seed_bytes));
    return BSIG_XWING_ERR_INTERNAL;
  }

  result = bsig_xwing_decapsulate(seed_bytes, public_key, ciphertext_bytes,
                                  secret);
  /* Zeroed by the core on failure, so this clears the output then too. */
  (*env)->SetByteArrayRegion(env, shared_secret, 0,
                             BSIG_XWING_SHARED_SECRET_BYTES,
                             (const jbyte *)secret);
  if ((*env)->ExceptionCheck(env)) {
    result = BSIG_XWING_ERR_INTERNAL;
  }

  bsig_wipe(seed_bytes, sizeof(seed_bytes));
  bsig_wipe(secret, sizeof(secret));
  return result;
}

/*
 * XWingNative.nativeSelfTest(): Int
 *
 * The core's known-answer test: BSIG_XWING_OK, or BSIG_XWING_ERR_SELF_TEST.
 */
JNIEXPORT jint JNICALL
Java_com_visionflutter_biometric_1signature_XWingNative_nativeSelfTest(
    JNIEnv *env, jclass clazz) {
  (void)env;
  (void)clazz;
  return bsig_xwing_self_test();
}

/*
 * The plugin's X-Wing entry points (see include/bsig_xwing.h), on top of
 * mlkem-native and TweetNaCl's X25519.
 *
 * This is the only file of the target that is compiled. It builds
 * mlkem-native through upstream's single compilation unit, for ML-KEM-768
 * only, and includes the X25519 code the same way. Everything they define is
 * `static`, so the object file exports exactly the functions declared in
 * bsig_xwing.h.
 *
 * Configuration, and why:
 * - no randomized API: the plugin derives keys from a seed and only ever
 *   decapsulates, so the library needs no `randombytes()`;
 * - no assembly backends: only the portable C sources are vendored. Upstream's
 *   inline-assembly value barriers and zeroization stay enabled.
 *
 * SHAKE256 and SHA3-256, which X-Wing needs for its own key expansion and
 * combiner, are the ones inside mlkem-native. They are not part of its public
 * API, which is why they are called by their internal names here; a compile
 * error on an update is the cue to look at how upstream now names them.
 *
 * The build needs the vendored directory on the header search path, because
 * upstream's sources include their configuration by bare file name.
 */

#include "include/bsig_xwing.h"

#if defined(__APPLE__) && !defined(__STDC_WANT_LIB_EXT1__)
#define __STDC_WANT_LIB_EXT1__ 1
#endif
#include <string.h>

/* ---- mlkem-native, for ML-KEM-768 ----------------------------------------- */

#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_NAMESPACE_PREFIX bsig_mlk
#define MLK_CONFIG_NO_RANDOMIZED_API
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static
#define MLK_CONFIG_EXTERNAL_API_QUALIFIER static

/* Upstream's code is built with upstream's warnings, not the app's; and the
 * parts of its API this file doesn't call are unused static functions. */
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#endif
#if defined(__clang__)
#pragma clang diagnostic ignored "-Weverything"
#endif

#include "mlkem_native/mlkem_native.c"

/* The single compilation unit undefines its constants at its end. Take the
 * sizes again; no declarations this time. */
#define MLK_CONFIG_CONSTANTS_ONLY
#include "mlkem_native/mlkem_native.h"

/* ---- X25519 ------------------------------------------------------------------- */

/* Zeroes a buffer in a way the compiler can't decide was pointless. */
static void bsig_wipe(void *buffer, size_t length) {
  if (buffer == NULL || length == 0) {
    return;
  }
#if defined(__APPLE__)
  (void)memset_s(buffer, length, 0, length);
#else
  volatile unsigned char *bytes = (volatile unsigned char *)buffer;
  while (length > 0) {
    length--;
    bytes[length] = 0;
  }
#endif
}

#include "tweetnacl/x25519.c"

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

/* ---- Checked against upstream at compile time ---------------------------- */

#define BSIG_STATIC_ASSERT(name, condition) \
  typedef char bsig_static_assert_##name[(condition) ? 1 : -1]

#define BSIG_MLKEM_PUBLIC_KEY_BYTES MLKEM768_PUBLICKEYBYTES
#define BSIG_MLKEM_SECRET_KEY_BYTES MLKEM768_SECRETKEYBYTES
#define BSIG_MLKEM_CIPHERTEXT_BYTES MLKEM768_CIPHERTEXTBYTES
#define BSIG_X25519_BYTES 32

BSIG_STATIC_ASSERT(mlkem_seed, 2 * MLKEM_SYMBYTES == 64);
BSIG_STATIC_ASSERT(mlkem_shared_secret,
                   MLKEM_BYTES == BSIG_XWING_SHARED_SECRET_BYTES);
BSIG_STATIC_ASSERT(public_key,
                   BSIG_XWING_PUBLIC_KEY_BYTES ==
                       BSIG_MLKEM_PUBLIC_KEY_BYTES + BSIG_X25519_BYTES);
BSIG_STATIC_ASSERT(ciphertext,
                   BSIG_XWING_CIPHERTEXT_BYTES ==
                       BSIG_MLKEM_CIPHERTEXT_BYTES + BSIG_X25519_BYTES);

/* ---- X-Wing (draft-connolly-cfrg-xwing-kem-11) ------------------------------- */

/* The u-coordinate of the X25519 base point. */
static const uint8_t bsig_x25519_base[BSIG_X25519_BYTES] = {9};

/* "\./" then "/^\": what ends the combiner's input (section 5.3). */
static const uint8_t bsig_xwing_label[6] = {0x5c, 0x2e, 0x2f,
                                            0x2f, 0x5e, 0x5c};

/* What expandDecapsulationKey (section 5.2) stretches the seed to: the two
 * 32-byte seeds of ML-KEM key generation, then the X25519 private key. */
#define BSIG_EXPANDED_BYTES 96
#define BSIG_EXPANDED_X25519_OFFSET 64

/* The combiner (section 5.3): SHA3-256(ss_M || ss_X || ct_X || pk_X || label). */
static void bsig_combine(uint8_t *shared_secret, const uint8_t *ss_m,
                         const uint8_t *ss_x, const uint8_t *ct_x,
                         const uint8_t *pk_x) {
  uint8_t input[4 * 32 + sizeof(bsig_xwing_label)];
  memcpy(input, ss_m, 32);
  memcpy(input + 32, ss_x, 32);
  memcpy(input + 64, ct_x, 32);
  memcpy(input + 96, pk_x, 32);
  memcpy(input + 128, bsig_xwing_label, sizeof(bsig_xwing_label));
  bsig_mlk_sha3_256(shared_secret, input, sizeof(input));
  bsig_wipe(input, sizeof(input));
}

int bsig_xwing_public_key(const uint8_t *seed, uint8_t *public_key) {
  if (seed == NULL || public_key == NULL) {
    bsig_wipe(public_key, BSIG_XWING_PUBLIC_KEY_BYTES);
    return BSIG_XWING_ERR_INTERNAL;
  }
  uint8_t expanded[BSIG_EXPANDED_BYTES];
  uint8_t secret_key[BSIG_MLKEM_SECRET_KEY_BYTES];
  int result = BSIG_XWING_ERR_INTERNAL;

  bsig_mlk_shake256(expanded, sizeof(expanded), seed, BSIG_XWING_SEED_BYTES);
  if (bsig_mlk_keypair_derand(public_key, secret_key, expanded) == 0) {
    bsig_x25519(public_key + BSIG_MLKEM_PUBLIC_KEY_BYTES,
                expanded + BSIG_EXPANDED_X25519_OFFSET, bsig_x25519_base);
    result = BSIG_XWING_OK;
  }

  bsig_wipe(expanded, sizeof(expanded));
  bsig_wipe(secret_key, sizeof(secret_key));
  if (result != BSIG_XWING_OK) {
    bsig_wipe(public_key, BSIG_XWING_PUBLIC_KEY_BYTES);
  }
  return result;
}

int bsig_xwing_decapsulate(const uint8_t *seed,
                           const uint8_t *expected_public_key,
                           const uint8_t *ciphertext, uint8_t *shared_secret) {
  if (seed == NULL || ciphertext == NULL || shared_secret == NULL) {
    bsig_wipe(shared_secret, BSIG_XWING_SHARED_SECRET_BYTES);
    return BSIG_XWING_ERR_INTERNAL;
  }
  uint8_t expanded[BSIG_EXPANDED_BYTES];
  uint8_t public_key[BSIG_XWING_PUBLIC_KEY_BYTES];
  uint8_t secret_key[BSIG_MLKEM_SECRET_KEY_BYTES];
  uint8_t ss_m[32];
  uint8_t ss_x[32];
  const uint8_t *ct_x = ciphertext + BSIG_MLKEM_CIPHERTEXT_BYTES;
  const uint8_t *sk_x = expanded + BSIG_EXPANDED_X25519_OFFSET;
  uint8_t *pk_x = public_key + BSIG_MLKEM_PUBLIC_KEY_BYTES;
  int result = BSIG_XWING_ERR_INTERNAL;

  bsig_mlk_shake256(expanded, sizeof(expanded), seed, BSIG_XWING_SEED_BYTES);
  if (bsig_mlk_keypair_derand(public_key, secret_key, expanded) != 0) {
    goto done;
  }
  bsig_x25519(pk_x, sk_x, bsig_x25519_base);
  /* Public values on both sides: an ordinary comparison is fine. */
  if (expected_public_key != NULL &&
      memcmp(public_key, expected_public_key, sizeof(public_key)) != 0) {
    result = BSIG_XWING_ERR_KEY_MISMATCH;
    goto done;
  }
  if (bsig_mlk_dec(ss_m, ciphertext, secret_key) != 0) {
    goto done;
  }
  bsig_x25519(ss_x, sk_x, ct_x);
  bsig_combine(shared_secret, ss_m, ss_x, ct_x, pk_x);
  result = BSIG_XWING_OK;

done:
  bsig_wipe(expanded, sizeof(expanded));
  bsig_wipe(secret_key, sizeof(secret_key));
  bsig_wipe(ss_m, sizeof(ss_m));
  bsig_wipe(ss_x, sizeof(ss_x));
  if (result != BSIG_XWING_OK) {
    bsig_wipe(shared_secret, BSIG_XWING_SHARED_SECRET_BYTES);
  }
  return result;
}

/*
 * EncapsulateDerand (section 5.4): the first half of `eseed` is ML-KEM's
 * randomness, the second the ephemeral X25519 key. The plugin never
 * encapsulates; this exists for the known-answer test, and for tests.
 */
static int bsig_encapsulate_derand(const uint8_t *public_key,
                                   const uint8_t *eseed, uint8_t *ciphertext,
                                   uint8_t *shared_secret) {
  uint8_t ss_m[32];
  uint8_t ss_x[32];
  const uint8_t *pk_x = public_key + BSIG_MLKEM_PUBLIC_KEY_BYTES;
  const uint8_t *ek_x = eseed + 32;
  uint8_t *ct_x = ciphertext + BSIG_MLKEM_CIPHERTEXT_BYTES;
  int result = BSIG_XWING_ERR_INTERNAL;

  /* Checks the ML-KEM encapsulation key as FIPS 203 section 7.2 requires. */
  if (bsig_mlk_enc_derand(ciphertext, ss_m, public_key, eseed) == 0) {
    bsig_x25519(ct_x, ek_x, bsig_x25519_base);
    bsig_x25519(ss_x, ek_x, pk_x);
    bsig_combine(shared_secret, ss_m, ss_x, ct_x, pk_x);
    result = BSIG_XWING_OK;
  }

  bsig_wipe(ss_m, sizeof(ss_m));
  bsig_wipe(ss_x, sizeof(ss_x));
  return result;
}

/* ---- Known-answer test ----------------------------------------------------------
 *
 * Code that compiles isn't necessarily code that computes the right thing on
 * the device it runs on. So before the first key is created or used, a fixed
 * seed is expanded, encapsulated to and decapsulated, and every result must
 * match the X-Wing vector of the HPKE post-quantum test vectors
 * (draft-ietf-hpke-pq, KEM 0x647a with HKDF-SHA256): its skRm, ikmE, pkRm,
 * enc and shared_secret. The public key and the ciphertext are compared by
 * their SHA3-256 digests, to keep two kilobytes of constants out of every
 * app. Test data, not secrets.
 */

static const uint8_t bsig_kat_seed[32] = {
    0xb3, 0xf9, 0x8b, 0x03, 0x12, 0x6a, 0x43, 0x1c, 0xce, 0xcc, 0x62,
    0xae, 0x0f, 0x68, 0xe1, 0x02, 0xc2, 0xd8, 0xe1, 0xcc, 0x7b, 0x21,
    0xba, 0x85, 0xd8, 0x21, 0xd8, 0xe3, 0x17, 0x61, 0xe0, 0xf8};
static const uint8_t bsig_kat_eseed[64] = {
    0xa3, 0xa8, 0x69, 0x09, 0x7e, 0x02, 0x41, 0x15, 0x8e, 0xca, 0x5d,
    0xc6, 0xc9, 0xe6, 0x95, 0xf9, 0xe0, 0xd2, 0xee, 0x5d, 0xb5, 0x1c,
    0x09, 0xc4, 0x35, 0xaa, 0xb6, 0x9d, 0x56, 0x50, 0x9a, 0x43, 0xd9,
    0x4f, 0xf7, 0x6d, 0x7d, 0x47, 0xcf, 0x79, 0xec, 0xf7, 0x53, 0x94,
    0x26, 0x12, 0x36, 0xce, 0xc0, 0x24, 0xbd, 0x84, 0x9c, 0xc7, 0x82,
    0xe1, 0x4f, 0x7f, 0x07, 0x38, 0xaf, 0x83, 0xda, 0xed};
static const uint8_t bsig_kat_public_key_sha3[32] = {
    0x93, 0x41, 0xea, 0x50, 0x55, 0xdd, 0x2d, 0x88, 0x1a, 0x61, 0xb7,
    0x05, 0x7f, 0x9e, 0xa2, 0x02, 0x11, 0x5c, 0xf0, 0x16, 0x65, 0x47,
    0x2c, 0x4b, 0x12, 0x23, 0x37, 0xcb, 0x2b, 0x70, 0x79, 0x90};
static const uint8_t bsig_kat_ciphertext_sha3[32] = {
    0x98, 0x37, 0x2b, 0xe6, 0x12, 0xbd, 0xdf, 0xe5, 0xae, 0x19, 0xa4,
    0xde, 0xd0, 0xd5, 0x3b, 0xdb, 0x7d, 0x10, 0x40, 0xf6, 0x26, 0xf4,
    0xfb, 0x3d, 0x97, 0x1d, 0x77, 0x5d, 0x2e, 0x70, 0x2b, 0xf7};
static const uint8_t bsig_kat_shared_secret[32] = {
    0xb9, 0x0c, 0xf1, 0x81, 0xd9, 0x53, 0x51, 0xd1, 0x09, 0x15, 0x69,
    0x48, 0x7c, 0xaa, 0xf6, 0xc3, 0x43, 0x4e, 0xeb, 0x18, 0x1a, 0x2c,
    0x4c, 0x04, 0x63, 0x19, 0x80, 0xce, 0x13, 0x9a, 0xfa, 0x67};

static int bsig_digest_is(const uint8_t *data, size_t length,
                          const uint8_t expected[32]) {
  uint8_t digest[32];
  bsig_mlk_sha3_256(digest, data, length);
  return memcmp(digest, expected, sizeof(digest)) == 0;
}

int bsig_xwing_self_test(void) {
  uint8_t public_key[BSIG_XWING_PUBLIC_KEY_BYTES];
  uint8_t ciphertext[BSIG_XWING_CIPHERTEXT_BYTES];
  uint8_t sent[BSIG_XWING_SHARED_SECRET_BYTES];
  uint8_t received[BSIG_XWING_SHARED_SECRET_BYTES];

  if (bsig_xwing_public_key(bsig_kat_seed, public_key) != BSIG_XWING_OK ||
      !bsig_digest_is(public_key, sizeof(public_key),
                      bsig_kat_public_key_sha3)) {
    return BSIG_XWING_ERR_SELF_TEST;
  }
  if (bsig_encapsulate_derand(public_key, bsig_kat_eseed, ciphertext, sent) !=
          BSIG_XWING_OK ||
      !bsig_digest_is(ciphertext, sizeof(ciphertext),
                      bsig_kat_ciphertext_sha3) ||
      memcmp(sent, bsig_kat_shared_secret, sizeof(sent)) != 0) {
    return BSIG_XWING_ERR_SELF_TEST;
  }
  if (bsig_xwing_decapsulate(bsig_kat_seed, public_key, ciphertext,
                             received) != BSIG_XWING_OK ||
      memcmp(received, bsig_kat_shared_secret, sizeof(received)) != 0) {
    return BSIG_XWING_ERR_SELF_TEST;
  }
  /* A ciphertext changed in its ML-KEM part, and one changed in its X25519
   * part, must both decapsulate to something else. */
  ciphertext[0] ^= 1;
  if (bsig_xwing_decapsulate(bsig_kat_seed, NULL, ciphertext, received) !=
          BSIG_XWING_OK ||
      memcmp(received, bsig_kat_shared_secret, sizeof(received)) == 0) {
    return BSIG_XWING_ERR_SELF_TEST;
  }
  ciphertext[0] ^= 1;
  ciphertext[BSIG_XWING_CIPHERTEXT_BYTES - 1] ^= 1;
  if (bsig_xwing_decapsulate(bsig_kat_seed, NULL, ciphertext, received) !=
          BSIG_XWING_OK ||
      memcmp(received, bsig_kat_shared_secret, sizeof(received)) == 0) {
    return BSIG_XWING_ERR_SELF_TEST;
  }
  return BSIG_XWING_OK;
}

#if defined(BSIG_XWING_TESTING)
int bsig_xwing_encapsulate_derand(const uint8_t *public_key,
                                  const uint8_t *eseed, uint8_t *ciphertext,
                                  uint8_t *shared_secret) {
  return bsig_encapsulate_derand(public_key, eseed, ciphertext, shared_secret);
}

void bsig_xwing_x25519(uint8_t *out, const uint8_t *scalar,
                       const uint8_t *point) {
  bsig_x25519(out, scalar, point);
}
#endif /* BSIG_XWING_TESTING */

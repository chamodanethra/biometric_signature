/*
 * X-Wing (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem-11) for the
 * plugin's post-quantum decryption keys (`DecryptionAlgorithm.xWing`).
 *
 * This is the engine on Android, and on iOS and macOS before version 26,
 * where CryptoKit has no X-Wing. A decryption key is a 32-byte seed, kept
 * encrypted at rest by the platform and handed to these functions only for
 * the length of one call.
 *
 * ML-KEM and SHA-3 are mlkem-native's (see mlkem_native/VENDORED.md), X25519
 * is TweetNaCl's (see tweetnacl/README.md). This header is everything the
 * rest of the plugin sees of them: functions that take the seed, never an
 * expanded private key, and that clear what they derived from it before they
 * return.
 *
 * The functions are stateless and may be called from any thread. They use
 * about 20 kB of stack.
 */

#ifndef BSIG_XWING_H
#define BSIG_XWING_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The decapsulation key: a seed everything else is derived from. */
#define BSIG_XWING_SEED_BYTES 32
/* The encapsulation key: the ML-KEM-768 key, then the X25519 key. */
#define BSIG_XWING_PUBLIC_KEY_BYTES 1216
/* A ciphertext: the ML-KEM-768 ciphertext, then the sender's X25519 key. */
#define BSIG_XWING_CIPHERTEXT_BYTES 1120
#define BSIG_XWING_SHARED_SECRET_BYTES 32

#define BSIG_XWING_OK 0
/* The library failed. Not expected for well-formed arguments. */
#define BSIG_XWING_ERR_INTERNAL (-1)
/* The seed doesn't belong to the public key the caller expected. */
#define BSIG_XWING_ERR_KEY_MISMATCH (-2)
/* The known-answer test produced a wrong answer: don't use this build. */
#define BSIG_XWING_ERR_SELF_TEST (-3)

/*
 * Writes the public key of the key pair that `seed` expands to.
 */
int bsig_xwing_public_key(const uint8_t seed[BSIG_XWING_SEED_BYTES],
                          uint8_t public_key[BSIG_XWING_PUBLIC_KEY_BYTES]);

/*
 * Writes the shared secret that `ciphertext` carries for the key pair `seed`
 * expands to.
 *
 * If `expected_public_key` is not NULL, the seed must expand to it, or the
 * call fails with BSIG_XWING_ERR_KEY_MISMATCH: a stored seed that no longer
 * matches its stored public key is reported as that, not as a ciphertext
 * that doesn't decrypt.
 *
 * A ciphertext made for another key is not an error. As X-Wing defines, it
 * yields a different secret, and whatever was encrypted under the real one
 * then fails to authenticate. On failure `shared_secret` is zeroed.
 */
int bsig_xwing_decapsulate(
    const uint8_t seed[BSIG_XWING_SEED_BYTES],
    const uint8_t *expected_public_key,
    const uint8_t ciphertext[BSIG_XWING_CIPHERTEXT_BYTES],
    uint8_t shared_secret[BSIG_XWING_SHARED_SECRET_BYTES]);

/*
 * Runs a known-answer test over key derivation, encapsulation and
 * decapsulation, with a vector from the HPKE post-quantum test vectors.
 * Returns BSIG_XWING_OK, or BSIG_XWING_ERR_SELF_TEST if this build computes
 * anything else. A few milliseconds: run it once before the first use.
 */
int bsig_xwing_self_test(void);

#if defined(BSIG_XWING_TESTING)
/*
 * For tests only, and only compiled with BSIG_XWING_TESTING: the plugin
 * decapsulates, it never encapsulates.
 */

/* X-Wing's EncapsulateDerand: `eseed` is all of the randomness. */
int bsig_xwing_encapsulate_derand(
    const uint8_t public_key[BSIG_XWING_PUBLIC_KEY_BYTES],
    const uint8_t eseed[64],
    uint8_t ciphertext[BSIG_XWING_CIPHERTEXT_BYTES],
    uint8_t shared_secret[BSIG_XWING_SHARED_SECRET_BYTES]);

/* X25519(scalar, point), RFC 7748. */
void bsig_xwing_x25519(uint8_t out[32], const uint8_t scalar[32],
                       const uint8_t point[32]);
#endif /* BSIG_XWING_TESTING */

#ifdef __cplusplus
}
#endif

#endif /* BSIG_XWING_H */

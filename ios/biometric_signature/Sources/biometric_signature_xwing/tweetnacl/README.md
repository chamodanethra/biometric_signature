# X25519 from TweetNaCl

`x25519.c` is the X25519 function (RFC 7748) of TweetNaCl, taken from

- https://tweetnacl.cr.yp.to/20140427/tweetnacl.c
- version 20140427
- SHA-256 `02e65bc3013ff2168983365e55906bc783c4c7e0a60d8100f17bb303a17175c4`

TweetNaCl is by Daniel J. Bernstein, Bernard van Gastel, Wesley Janssen, Tanja
Lange, Peter Schwabe and Sjaak Smetsers, and is in the public domain.

X-Wing needs X25519, mlkem-native doesn't contain it, and Android has none
before API 33. TweetNaCl's is small enough to read in one sitting, has no
secret-dependent branches or table lookups, and its functional correctness
has a published machine-checked proof (Schwabe, Viguier, Weerwag, Wiedijk, "A
Coq proof of the correctness of X25519 in TweetNaCl", IACR ePrint 2021/428).
That proof is about upstream's code. This copy was not checked against the
proof's sources, and the proof says nothing about timing.

## What was taken

Upstream lines 273-317 and 335-443: `car25519`, `sel25519`, `pack25519`,
`unpack25519`, `A`, `Z`, `M`, `S`, `inv25519` and `crypto_scalarmult`, plus
the constant `_121665`. `pow2523`, which sits between them, belongs to
Ed25519 and was left out, as was the rest of the library.

## What was changed

- **Names.** The bodies keep upstream's short names. A block of `#define`s at
  the top maps them to `bsig_x25519_…` ones (and `crypto_scalarmult` to
  `bsig_x25519`), and undefines them again at the end, because this code is
  compiled in one translation unit with mlkem-native. Upstream's `u8` and
  `i64` typedefs became macros for the same types, for the same reason.
- **`crypto_scalarmult` is `static`.**
- **One expression in `car25519`:** `o[i]-=c<<16;` became `o[i]-=c*65536;`.
  The value is the same. `c` can be negative there, and ISO C leaves a left
  shift of a negative value undefined.
- **Wipes.** Every line marked `/* bsig: */` is an added call to
  `bsig_wipe()`, clearing the clamped scalar, the ladder state and the
  intermediate values of a multiplication before the function returns.

The code still relies, as upstream does, on `>>` of a negative `long long`
being an arithmetic shift, which every compiler this plugin is built with
provides.

To compare with upstream, strip the `#define`/`#undef` blocks, the header
comment and the `/* bsig: */` lines, and diff against those line ranges.

## Tests

`example/packages/examples_shared/test/native_xwing_test.dart` runs the RFC
7748 test vectors, including the 1,000-iteration one, against this code.

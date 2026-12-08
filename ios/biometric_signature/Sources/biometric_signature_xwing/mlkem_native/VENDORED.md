# mlkem-native

A C implementation of ML-KEM (FIPS 203), vendored unmodified from

- repository: https://github.com/pq-code-package/mlkem-native
- tag: v2.1.0
- commit: 4d69d6b0358e678e3a694ea1bb8404a41770f68e (2026-11-26)

Licensed under Apache-2.0 OR ISC OR MIT; see [LICENSE](LICENSE).

## What is here

From the upstream `mlkem/` directory:

- `mlkem_native.c`, the single compilation unit that includes every source
  file, `mlkem_native.h` and `mlkem_native_config.h`;
- `src/*.c`, `src/*.h`, `src/*.inc` and `src/fips202/*.c`, `src/fips202/*.h`.

Left out: the assembly backends (`src/native`, `src/fips202/native`), which
this build doesn't enable, and everything outside `mlkem/` (tests, proofs,
examples, build files).

Nothing in this directory is compiled on its own. `../bsig_xwing.c` includes
`mlkem_native.c` once, for ML-KEM-768, with the configuration it needs.

## Updating

Run `tool/vendor_mlkem_native.sh <tag> <commit>` from the repository root and
commit the result. Don't edit these files: `tool/check_mlkem_native.sh`
compares them with `MANIFEST.sha256`.

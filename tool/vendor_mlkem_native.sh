#!/usr/bin/env bash
#
# Vendors mlkem-native, the C implementation of ML-KEM (FIPS 203) behind X-Wing
# decryption keys (DecryptionAlgorithm.xWing) on Android, and on iOS and macOS
# before version 26.
#
#   tool/vendor_mlkem_native.sh <tag> <commit>
#   tool/vendor_mlkem_native.sh v2.1.0 4d69d6b0358e678e3a694ea1bb8404a41770f68e
#
# It fetches the tag from GitHub, refuses it unless it is exactly <commit>,
# and copies the library sources, unmodified, to
#
#   ios/biometric_signature/Sources/biometric_signature_xwing/mlkem_native/
#
# with a VENDORED.md saying where they came from and a MANIFEST.sha256 of every
# file. Only what a portable C build needs is taken: no assembly backends, no
# tests, no proofs.
#
# The sources live in the iOS tree because a Swift package can't reach outside
# its own directory. Android compiles them from there (see
# android/src/main/cpp/CMakeLists.txt), and macOS through one symlink per file,
# as its Swift sources already do. The script recreates all of those links,
# including the ones of the plugin's own files in that directory. They are
# per-file because `dart pub publish` before Dart 3.7 refuses packages with
# directory symlinks. After adding or removing one of the plugin's own files
# there, recreate just the links with
#
#   tool/vendor_mlkem_native.sh --links-only
#
# tool/check_mlkem_native.sh verifies the result without the network.

set -euo pipefail

repository="https://github.com/pq-code-package/mlkem-native"
root="$(cd "$(dirname "$0")/.." && pwd)"
target="biometric_signature_xwing"
ios_dir="$root/ios/biometric_signature/Sources/$target"
macos_dir="$root/macos/biometric_signature/Sources/$target"
vendored="$ios_dir/mlkem_native"

# One symlink per file for macOS, mirroring the iOS directory.
link_for_macos() {
  rm -rf "$macos_dir"
  (
    cd "$ios_dir"
    find . -type f | LC_ALL=C sort | sed 's|^\./||'
  ) | while IFS= read -r file; do
    mkdir -p "$macos_dir/$(dirname "$file")"
    # From the link's directory up to the repository root: four levels to
    # leave macos/biometric_signature/Sources/<target>, one more per
    # subdirectory.
    up="../../../.."
    directory="$(dirname "$file")"
    while [ "$directory" != "." ]; do
      up="$up/.."
      directory="$(dirname "$directory")"
    done
    ln -s "$up/ios/biometric_signature/Sources/$target/$file" "$macos_dir/$file"
  done
  echo "  $(find "$macos_dir" -type l | wc -l | tr -d ' ') symlinks in ${macos_dir#"$root"/}"
}

if [ "$#" -eq 1 ] && [ "$1" = "--links-only" ]; then
  echo "Recreated the macOS symlinks:"
  link_for_macos
  exit 0
fi
if [ "$#" -ne 2 ]; then
  echo "usage: $0 <tag> <commit>" >&2
  echo "       $0 --links-only" >&2
  exit 64
fi
tag="$1"
commit="$2"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$tag" \
  "$repository.git" "$work/upstream"
actual="$(git -C "$work/upstream" rev-parse 'HEAD^{commit}')"
if [ "$actual" != "$commit" ]; then
  echo "Tag $tag is commit $actual, not $commit. Nothing was changed." >&2
  exit 1
fi
date="$(git -C "$work/upstream" show -s --format=%cs HEAD)"
upstream="$work/upstream/mlkem"

rm -rf "$vendored"
mkdir -p "$vendored/src/fips202"
cp "$upstream/mlkem_native.c" "$upstream/mlkem_native.h" \
  "$upstream/mlkem_native_config.h" "$vendored/"
find "$upstream/src" -maxdepth 1 -type f \
  \( -name '*.c' -o -name '*.h' -o -name '*.inc' \) -exec cp {} "$vendored/src/" \;
find "$upstream/src/fips202" -maxdepth 1 -type f \
  \( -name '*.c' -o -name '*.h' \) -exec cp {} "$vendored/src/fips202/" \;
cp "$work/upstream/LICENSE" "$vendored/LICENSE"

cat > "$vendored/VENDORED.md" <<VENDORED
# mlkem-native

A C implementation of ML-KEM (FIPS 203), vendored unmodified from

- repository: $repository
- tag: $tag
- commit: $commit ($date)

Licensed under Apache-2.0 OR ISC OR MIT; see [LICENSE](LICENSE).

## What is here

From the upstream \`mlkem/\` directory:

- \`mlkem_native.c\`, the single compilation unit that includes every source
  file, \`mlkem_native.h\` and \`mlkem_native_config.h\`;
- \`src/*.c\`, \`src/*.h\`, \`src/*.inc\` and \`src/fips202/*.c\`, \`src/fips202/*.h\`.

Left out: the assembly backends (\`src/native\`, \`src/fips202/native\`), which
this build doesn't enable, and everything outside \`mlkem/\` (tests, proofs,
examples, build files).

Nothing in this directory is compiled on its own. \`../bsig_xwing.c\` includes
\`mlkem_native.c\` once, for ML-KEM-768, with the configuration it needs.

## Updating

Run \`tool/vendor_mlkem_native.sh <tag> <commit>\` from the repository root and
commit the result. Don't edit these files: \`tool/check_mlkem_native.sh\`
compares them with \`MANIFEST.sha256\`.
VENDORED

(
  cd "$vendored"
  find . -type f ! -name MANIFEST.sha256 | LC_ALL=C sort | sed 's|^\./||' |
    while IFS= read -r file; do shasum -a 256 "$file"; done > MANIFEST.sha256
)

echo "Vendored mlkem-native $tag ($commit):"
echo "  $(find "$vendored" -type f | wc -l | tr -d ' ') files in ${vendored#"$root"/}"
link_for_macos

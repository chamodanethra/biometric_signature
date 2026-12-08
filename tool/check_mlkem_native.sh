#!/usr/bin/env bash
#
# Checks the X-Wing C sources without the network:
#
# - every vendored mlkem-native file matches MANIFEST.sha256, and nothing was
#   added or removed;
# - macOS has exactly one symlink per iOS file in the C target, each resolving
#   to that file, and no directory symlinks (`dart pub publish` before Dart 3.7
#   refuses those);
# - no file of the target sits under a directory name that .pubignore drops at
#   any depth, which would publish a package that can't be built.
#
#   tool/check_mlkem_native.sh
#
# tool/vendor_mlkem_native.sh produces what this checks.

set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
target="biometric_signature_xwing"
ios_dir="$root/ios/biometric_signature/Sources/$target"
macos_dir="$root/macos/biometric_signature/Sources/$target"
vendored="$ios_dir/mlkem_native"
failed=0

fail() {
  echo "FAIL: $*" >&2
  failed=1
}

(cd "$vendored" && shasum -a 256 -c --quiet MANIFEST.sha256) ||
  fail "a vendored file differs from MANIFEST.sha256"

listed="$(cd "$vendored" && sed 's/^[0-9a-f]*  //' MANIFEST.sha256 | LC_ALL=C sort)"
present="$(cd "$vendored" && find . -type f ! -name MANIFEST.sha256 | sed 's|^\./||' | LC_ALL=C sort)"
[ "$listed" = "$present" ] ||
  fail "the vendored files are not the ones MANIFEST.sha256 lists"

ios_files="$(cd "$ios_dir" && find . -type f | sed 's|^\./||' | LC_ALL=C sort)"
macos_links="$(cd "$macos_dir" && find . -type l | sed 's|^\./||' | LC_ALL=C sort)"
[ "$ios_files" = "$macos_links" ] ||
  fail "macOS does not have one symlink per iOS file; rerun tool/vendor_mlkem_native.sh --links-only"

[ -z "$(cd "$macos_dir" && find . -type f)" ] ||
  fail "macOS has regular files where symlinks are expected"

while IFS= read -r file; do
  [ -n "$file" ] || continue
  link="$macos_dir/$file"
  [ -f "$link" ] || { fail "$file: the macOS symlink does not resolve to a file"; continue; }
  cmp -s "$link" "$ios_dir/$file" || fail "$file: the macOS symlink points somewhere else"
done <<< "$macos_links"

# .pubignore patterns without a leading slash match at any depth, so a
# directory with one of these names would silently vanish from the package.
while IFS= read -r pattern; do
  case "$pattern" in
    ''|'#'*|/*|*/*/) continue ;;
    */) name="${pattern%/}" ;;
    *) continue ;;
  esac
  case "$name" in */*) continue ;; esac
  dropped="$(cd "$ios_dir" && find . -type d -name "$name" | head -1)"
  [ -z "$dropped" ] ||
    fail "$dropped would be dropped from the published package by '$pattern' in .pubignore"
done < "$root/.pubignore"

if [ "$failed" -ne 0 ]; then
  exit 1
fi
echo "mlkem-native: $(echo "$present" | wc -l | tr -d ' ') vendored files match the manifest, $(echo "$macos_links" | wc -l | tr -d ' ') macOS symlinks resolve."

#!/usr/bin/env bash
#
# Offline security & supply-chain checks for biometric_signature:
#
#   1. Runs tool/check_mlkem_native.sh (vendored ML-KEM manifest, macOS
#      symlinks, and .pubignore directory collision checks).
#   2. Verifies the SHA-256 digest of the adapted TweetNaCl X25519 source
#      (ios/biometric_signature/Sources/biometric_signature_xwing/tweetnacl/x25519.c).
#   3. Scans handwritten native plugin sources for debug-logging calls
#      (Log.d/v/i/w/e/wtf, printStackTrace, NSLog, os_log, OutputDebugString[AW]),
#      excluding Pigeon-generated files and vendored mlkem_native/.
#   4. Optionally emits a CycloneDX 1.5 JSON SBOM covering the plugin, declared
#      dependencies, and vendored cryptographic sources.
#
# Usage:
#   tool/check_security_supply_chain.sh
#   tool/check_security_supply_chain.sh --sbom path/to/sbom.cdx.json

set -euo pipefail

sbom_path=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --sbom)
      if [ "$#" -lt 2 ] || [ -z "$2" ]; then
        echo "error: --sbom requires a file path" >&2
        exit 64
      fi
      sbom_path="$2"
      shift 2
      ;;
    --sbom=*)
      sbom_path="${1#--sbom=}"
      if [ -z "$sbom_path" ]; then
        echo "error: --sbom requires a non-empty file path" >&2
        exit 64
      fi
      shift
      ;;
    -h|--help)
      echo "usage: $0 [--sbom <file>]"
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      echo "usage: $0 [--sbom <file>]" >&2
      exit 64
      ;;
  esac
done

root="$(cd "$(dirname "$0")/.." && pwd)"
tweetnacl_x25519="$root/ios/biometric_signature/Sources/biometric_signature_xwing/tweetnacl/x25519.c"
expected_tweetnacl_sha256="bdca0c81e70a5202a2713e47ee037ba5665f23136261204cf5d8f34f3232c6e5"

sha256_file() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    echo "error: neither shasum nor sha256sum is available" >&2
    exit 1
  fi
}

# 1. Verify vendored mlkem-native manifest, macOS symlinks, and .pubignore.
bash "$root/tool/check_mlkem_native.sh"

# 2. Verify adapted tweetnacl/x25519.c integrity.
if [ ! -f "$tweetnacl_x25519" ]; then
  echo "FAIL: missing $tweetnacl_x25519" >&2
  exit 1
fi
actual_tweetnacl_sha256="$(sha256_file "$tweetnacl_x25519")"
if [ "$actual_tweetnacl_sha256" != "$expected_tweetnacl_sha256" ]; then
  echo "FAIL: tweetnacl/x25519.c SHA-256 mismatch" >&2
  echo "  expected: $expected_tweetnacl_sha256" >&2
  echo "  actual:   $actual_tweetnacl_sha256" >&2
  exit 1
fi
echo "tweetnacl/x25519.c: SHA-256 verified ($actual_tweetnacl_sha256)."

# 3. Check handwritten native sources for debug logging / stack-trace leaks.
python3 - "$root" <<'PY'
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
scan_roots = [
    root / "android" / "src" / "main",
    root / "ios" / "biometric_signature" / "Sources" / "biometric_signature",
    root / "ios" / "biometric_signature" / "Sources" / "biometric_signature_xwing",
    root / "windows",
]
extensions = {".kt", ".java", ".swift", ".c", ".cc", ".cpp", ".h", ".hpp", ".m", ".mm"}
excluded_dirs = {"mlkem_native"}
excluded_names = re.compile(r"^(BiometricSignatureApi\.|messages\.g\.)")
forbidden = re.compile(
    r"\b(?:Log\.(?:d|v|i|w|e|wtf)|NSLog|os_log|OutputDebugString[AW]?)\s*\("
    r"|\.printStackTrace\s*\("
)

def strip_comments_preserving_lines(text: str) -> str:
    out = []
    i = 0
    n = len(text)
    in_block = False
    in_line = False
    in_str = None
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_block:
            if ch == "*" and nxt == "/":
                in_block = False
                out.append("  ")
                i += 2
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
        elif in_line:
            if ch == "\n":
                in_line = False
                out.append("\n")
            else:
                out.append(" ")
            i += 1
        elif in_str is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
        else:
            if ch == "/" and nxt == "*":
                in_block = True
                out.append("  ")
                i += 2
            elif ch == "/" and nxt == "/":
                in_line = True
                out.append("  ")
                i += 2
            elif ch in ('"', "'"):
                in_str = ch
                out.append(ch)
                i += 1
            else:
                out.append(ch)
                i += 1
    return "".join(out)

findings = []
files_scanned = 0

for base in scan_roots:
    if not base.exists():
        continue
    for path in sorted(base.rglob("*")):
        if not path.is_file():
            continue
        if path.suffix not in extensions:
            continue
        if any(part in excluded_dirs for part in path.relative_to(base).parts):
            continue
        if excluded_names.match(path.name):
            continue
        files_scanned += 1
        raw = path.read_text(encoding="utf-8", errors="replace")
        cleaned = strip_comments_preserving_lines(raw)
        for lineno, line in enumerate(cleaned.splitlines(), start=1):
            m = forbidden.search(line)
            if m:
                rel = path.relative_to(root)
                findings.append(f"{rel}:{lineno}: {m.group(0).strip()}")

if findings:
    print("FAIL: forbidden debug logging call(s) found in native sources:", file=sys.stderr)
    for item in findings:
        print(f"  {item}", file=sys.stderr)
    sys.exit(1)

print(f"native log scan: 0 forbidden logging calls across {files_scanned} files.")
PY

# 4. Optionally generate CycloneDX 1.5 JSON SBOM.
if [ -n "$sbom_path" ]; then
  python3 - "$root" "$sbom_path" "$actual_tweetnacl_sha256" <<'PY'
import datetime
import hashlib
import json
import pathlib
import re
import sys
import uuid

root = pathlib.Path(sys.argv[1])
sbom_path = pathlib.Path(sys.argv[2])
tweetnacl_sha256 = sys.argv[3]

def sha256_of(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

pubspec = (root / "pubspec.yaml").read_text(encoding="utf-8")
version_match = re.search(r"^version:\s*([^\s]+)", pubspec, re.M)
plugin_version = version_match.group(1) if version_match else "0.0.0"

# Parse runtime dependencies from pubspec.yaml (simple top-level block parser).
dart_runtime_deps = []
in_deps = False
for line in pubspec.splitlines():
    if re.match(r"^dependencies:\s*$", line):
        in_deps = True
        continue
    if in_deps and re.match(r"^\S", line):
        in_deps = False
    if in_deps:
        m = re.match(r"^  ([a-zA-Z0-9_]+):\s*(.+)?$", line)
        if m:
            dep_name, dep_ver = m.group(1), (m.group(2) or "").strip()
            if dep_name == "flutter":
                continue
            if dep_ver:
                dart_runtime_deps.append((dep_name, dep_ver))

# Parse Gradle runtime and build dependencies from android/build.gradle.
gradle_text = (root / "android" / "build.gradle").read_text(encoding="utf-8")
kotlin_ver_match = re.search(r'ext\.kotlin_version\s*=\s*"([^"]+)"', gradle_text)
kotlin_version = kotlin_ver_match.group(1) if kotlin_ver_match else "unknown"

gradle_runtime_deps = []
for m in re.finditer(r'implementation\("([^:]+):([^:]+):([^"]+)"\)', gradle_text):
    gradle_runtime_deps.append((m.group(1), m.group(2), m.group(3)))

gradle_build_deps = []
for m in re.finditer(r'classpath\("([^:]+):([^:]+):([^"]+)"\)', gradle_text):
    ver = m.group(3).replace("$kotlin_version", kotlin_version)
    gradle_build_deps.append((m.group(1), m.group(2), ver))

# Parse vendored mlkem-native provenance.
mlkem_dir = root / "ios" / "biometric_signature" / "Sources" / "biometric_signature_xwing" / "mlkem_native"
vendored_md = (mlkem_dir / "VENDORED.md").read_text(encoding="utf-8")
mlkem_tag = (re.search(r"^- tag:\s*(\S+)", vendored_md, re.M) or [None, "unknown"])[1]
mlkem_commit = (re.search(r"^- commit:\s*([0-9a-f]{40})", vendored_md, re.M) or [None, "unknown"])[1]
mlkem_manifest_sha256 = sha256_of(mlkem_dir / "MANIFEST.sha256")

# Parse TweetNaCl upstream reference.
tweetnacl_md = (root / "ios" / "biometric_signature" / "Sources" / "biometric_signature_xwing" / "tweetnacl" / "README.md").read_text(encoding="utf-8")
tweetnacl_ver = (re.search(r"^- version\s+(\S+)", tweetnacl_md, re.M) or [None, "unknown"])[1]
tweetnacl_upstream_sha = (re.search(r"SHA-256\s+`([0-9a-f]{64})`", tweetnacl_md) or [None, "unknown"])[1]

root_ref = f"pkg:pub/biometric_signature@{plugin_version}"
components = []
depends_on = []

for name, constraint in dart_runtime_deps:
    ref = f"pkg:pub/{name}@{constraint.lstrip('^>=<~ ')}"
    components.append({
        "type": "library",
        "bom-ref": ref,
        "name": name,
        "version": constraint,
        "scope": "required",
        "purl": f"pkg:pub/{name}",
        "properties": [
            {"name": "biometric_signature:ecosystem", "value": "pub"},
            {"name": "biometric_signature:version_constraint", "value": constraint},
            {"name": "biometric_signature:note", "value": "Dart library package declares constraints without a committed root pubspec.lock; consumers must generate an application SBOM from their own pubspec.lock."},
        ],
    })
    depends_on.append(ref)

for group, artifact, ver in gradle_runtime_deps:
    ref = f"pkg:maven/{group}/{artifact}@{ver}"
    props = [
        {"name": "biometric_signature:ecosystem", "value": "maven"},
        {"name": "biometric_signature:platform", "value": "android"},
    ]
    if any(tag in ver.lower() for tag in ("alpha", "beta", "rc", "snapshot")):
        props.append({"name": "biometric_signature:prerelease", "value": "true"})
    components.append({
        "type": "library",
        "bom-ref": ref,
        "group": group,
        "name": artifact,
        "version": ver,
        "scope": "required",
        "purl": ref,
        "properties": props,
    })
    depends_on.append(ref)

for group, artifact, ver in gradle_build_deps:
    ref = f"pkg:maven/{group}/{artifact}@{ver}?scope=build"
    components.append({
        "type": "library",
        "bom-ref": ref,
        "group": group,
        "name": artifact,
        "version": ver,
        "scope": "excluded",
        "purl": f"pkg:maven/{group}/{artifact}@{ver}",
        "properties": [
            {"name": "biometric_signature:ecosystem", "value": "maven"},
            {"name": "biometric_signature:platform", "value": "android"},
            {"name": "biometric_signature:role", "value": "build-plugin"},
        ],
    })

mlkem_ref = f"pkg:github/pq-code-package/mlkem-native@{mlkem_commit}"
components.append({
    "type": "library",
    "bom-ref": mlkem_ref,
    "name": "mlkem-native",
    "version": mlkem_tag.lstrip("v"),
    "scope": "optional",
    "purl": mlkem_ref,
    "licenses": [
        {"expression": "Apache-2.0 OR ISC OR MIT"}
    ],
    "hashes": [
        {"alg": "SHA-256", "content": mlkem_manifest_sha256}
    ],
    "properties": [
        {"name": "biometric_signature:vendored", "value": "true"},
        {"name": "biometric_signature:unmodified", "value": "true"},
        {"name": "biometric_signature:upstream_commit", "value": mlkem_commit},
        {"name": "biometric_signature:feature_flag", "value": "biometricSignature.xwing / BIOMETRIC_SIGNATURE_XWING"},
        {"name": "biometric_signature:hash_subject", "value": "MANIFEST.sha256"},
        {"name": "biometric_signature:algorithm", "value": "ML-KEM-768 (FIPS 203), SHAKE256/SHA3-256"},
    ],
})
depends_on.append(mlkem_ref)

tweetnacl_ref = f"pkg:generic/tweetnacl-x25519@{tweetnacl_ver}-bsig"
components.append({
    "type": "library",
    "bom-ref": tweetnacl_ref,
    "name": "tweetnacl-x25519",
    "version": tweetnacl_ver,
    "scope": "optional",
    "licenses": [
        {"license": {"name": "Public Domain"}}
    ],
    "hashes": [
        {"alg": "SHA-256", "content": tweetnacl_sha256}
    ],
    "properties": [
        {"name": "biometric_signature:vendored", "value": "true"},
        {"name": "biometric_signature:unmodified", "value": "false"},
        {"name": "biometric_signature:upstream_source", "value": f"https://tweetnacl.cr.yp.to/{tweetnacl_ver}/tweetnacl.c"},
        {"name": "biometric_signature:upstream_sha256", "value": tweetnacl_upstream_sha},
        {"name": "biometric_signature:feature_flag", "value": "biometricSignature.xwing / BIOMETRIC_SIGNATURE_XWING"},
        {"name": "biometric_signature:algorithm", "value": "X25519 (RFC 7748)"},
    ],
})
depends_on.append(tweetnacl_ref)

# Deterministic namespace UUID derived from plugin version + vendored hashes
# so repeated runs on the same tree stay reproducible for audits.
seed_str = f"{root_ref}:{mlkem_commit}:{mlkem_manifest_sha256}:{tweetnacl_sha256}"
serial_uuid = uuid.uuid5(uuid.NAMESPACE_URL, f"https://github.com/chamodanethra/biometric_signature/{seed_str}")

sbom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "serialNumber": f"urn:uuid:{serial_uuid}",
    "version": 1,
    "metadata": {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tools": {
            "components": [
                {
                    "type": "application",
                    "name": "check_security_supply_chain.sh",
                    "version": plugin_version,
                }
            ]
        },
        "component": {
            "type": "library",
            "bom-ref": root_ref,
            "name": "biometric_signature",
            "version": plugin_version,
            "purl": root_ref,
            "licenses": [{"license": {"id": "MIT"}}],
            "externalReferences": [
                {"type": "vcs", "url": "https://github.com/chamodanethra/biometric_signature"},
            ],
        },
    },
    "components": components,
    "dependencies": [
        {"ref": root_ref, "dependsOn": depends_on},
    ],
}

sbom_path.parent.mkdir(parents=True, exist_ok=True)
sbom_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
print(f"SBOM written: {sbom_path} (CycloneDX 1.5, {len(components)} components).")
PY
fi

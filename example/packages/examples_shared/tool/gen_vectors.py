#!/usr/bin/env python3
"""Generates signature, RSA-OAEP and ML-DSA test vectors with the OpenSSL CLI.

Python standard library + `openssl` only. Three modes:

Default (OpenSSL 3.x): writes test/fixtures/vectors/openssl_vectors.json from
freshly generated keys:

  - RSA-2048 PKCS#1 v1.5 signatures with SHA-256/384/512
  - ECDSA P-256/SHA-256 (low-S and high-S), P-256/SHA-384, P-384/SHA-384
  - RSA-OAEP SHA-256 ciphertexts with MGF1-SHA-1 (Android keystore) and
    MGF1-SHA-256 (Apple)

`ml-dsa` (OpenSSL 3.5+): writes test/fixtures/ml_dsa/openssl_vectors.json.
All of it comes from fixed seeds and signing without fresh randomness, so
regenerating gives the same file:

  - ML-DSA-65 / ML-DSA-87 key generation from a seed: raw public key,
    expanded private key (FIPS 204 `sk`) and SPKI
  - deterministic signatures with and without a context string, and one with
    explicit per-signature randomness (`test-entropy`)
  - SHA-256 digests of more keys and deterministic signatures, including
    messages picked because signing them takes a rare path

`ml-dsa-acvp` (no OpenSSL): trims NIST ACVP sample files down to
test/fixtures/ml_dsa/acvp_vectors.json. Download
`ML-DSA-{keyGen,sigGen,sigVer}-FIPS204/internalProjection.json` from
https://github.com/usnistgov/ACVP-Server (gen-val/json-files) at one commit,
keeping the directory names. They are untrusted input: put them in a
directory of their own and run Python isolated (`-I`).

Usage:
  python3 tool/gen_vectors.py [path/to/openssl]
  python3 tool/gen_vectors.py ml-dsa [path/to/openssl]
  python3 -I tool/gen_vectors.py ml-dsa-acvp <json-files dir> <commit hash>
"""

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile

ARGS = sys.argv[1:]
MODE = ARGS.pop(0) if ARGS and ARGS[0] in ("ml-dsa", "ml-dsa-acvp") else "classic"
OPENSSL = ARGS[0] if ARGS and MODE != "ml-dsa-acvp" else "openssl"
FIXTURES = os.path.join(os.path.dirname(__file__), "..", "test", "fixtures")
OUT = os.path.join(FIXTURES, "vectors", "openssl_vectors.json")
P256_N = int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)

MESSAGE = b"biometric_signature: server-side verification vector"
OAEP_PLAINTEXT = "RSA-OAEP vector encrypted by openssl pkeyutl"


def run(*args, stdin=None):
    return subprocess.run([OPENSSL, *args], input=stdin, check=True, capture_output=True).stdout


def b64(data):
    return base64.b64encode(data).decode()


def der_len(n):
    if n < 0x80:
        return bytes([n])
    out = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(out)]) + out


def der_int(v):
    raw = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + der_len(len(raw)) + raw


def read_len(buf, i):
    first = buf[i]
    if first < 0x80:
        return first, i + 1
    count = first & 0x7F
    return int.from_bytes(buf[i + 1 : i + 1 + count], "big"), i + 1 + count


def parse_ecdsa(sig):
    assert sig[0] == 0x30
    _, i = read_len(sig, 1)
    values = []
    for _ in range(2):
        assert sig[i] == 0x02
        n, i = read_len(sig, i + 1)
        values.append(int.from_bytes(sig[i : i + n], "big"))
        i += n
    return values


def ecdsa_der(r, s):
    body = der_int(r) + der_int(s)
    return b"\x30" + der_len(len(body)) + body


def main():
    with tempfile.TemporaryDirectory() as tmp:
        def path(name):
            return os.path.join(tmp, name)

        run("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", path("rsa.pem"))
        run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", path("p256.pem"))
        run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384", "-out", path("p384.pem"))
        with open(path("msg.bin"), "wb") as f:
            f.write(MESSAGE)

        def spki(key):
            return run("pkey", "-in", path(key), "-pubout", "-outform", "DER")

        def pkcs8(key):
            return run("pkey", "-in", path(key), "-outform", "DER")

        def sign(key, digest):
            return run("dgst", f"-{digest}", "-sign", path(key), path("msg.bin"))

        def verify(key, digest, sig):
            with open(path("sig.bin"), "wb") as f:
                f.write(sig)
            run("dgst", f"-{digest}", "-verify", path(key + ".pub"), "-signature", path("sig.bin"), path("msg.bin"))

        for key in ("rsa.pem", "p256.pem", "p384.pem"):
            run("pkey", "-in", path(key), "-pubout", "-out", path(key + ".pub"))

        # Find one low-S and one high-S P-256 signature.
        low = high = None
        while low is None or high is None:
            sig = sign("p256.pem", "sha256")
            r, s = parse_ecdsa(sig)
            if s > P256_N // 2:
                high = high or sig
            else:
                low = low or sig
        verify("p256.pem", "sha256", high)

        signatures = {
            "rsa_sha256": sign("rsa.pem", "sha256"),
            "rsa_sha384": sign("rsa.pem", "sha384"),
            "rsa_sha512": sign("rsa.pem", "sha512"),
            "p256_sha256_lowS": low,
            "p256_sha256_highS": high,
            "p256_sha384": sign("p256.pem", "sha384"),
            "p384_sha384": sign("p384.pem", "sha384"),
        }

        def oaep(mgf1):
            with open(path("plain.txt"), "wb") as f:
                f.write(OAEP_PLAINTEXT.encode())
            return run(
                "pkeyutl", "-encrypt", "-pubin", "-inkey", path("rsa.pem.pub"), "-in", path("plain.txt"),
                "-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256",
                "-pkeyopt", f"rsa_mgf1_md:{mgf1}",
            )

        out = {
            "generator": "tool/gen_vectors.py (" + run("version").decode().strip() + ")",
            "message": b64(MESSAGE),
            "keys": {
                "rsa2048": {"spki": b64(spki("rsa.pem")), "pkcs8": b64(pkcs8("rsa.pem"))},
                "p256": {"spki": b64(spki("p256.pem")), "pkcs8": b64(pkcs8("p256.pem"))},
                "p384": {"spki": b64(spki("p384.pem")), "pkcs8": b64(pkcs8("p384.pem"))},
            },
            "signatures": {name: b64(sig) for name, sig in signatures.items()},
            "oaep": {
                "plaintext": OAEP_PLAINTEXT,
                "mgf1_sha1": b64(oaep("sha1")),
                "mgf1_sha256": b64(oaep("sha256")),
            },
        }
    with open(OUT, "w") as f:
        json.dump(out, f, indent=2, sort_keys=True)
        f.write("\n")
    print("wrote", os.path.normpath(OUT))


# --- ML-DSA (FIPS 204) -------------------------------------------------------

ML_DSA_DIR = os.path.join(FIXTURES, "ml_dsa")
# Parameter set -> (public key, expanded private key, signature) byte lengths.
ML_DSA_SETS = {"ML-DSA-65": (1952, 4032, 3309), "ML-DSA-87": (2592, 4896, 4627)}
ML_DSA_MESSAGE = b"biometric_signature: ML-DSA verification vector"
ML_DSA_CONTEXT = b"examples_shared"
ML_DSA_FULL_KEYS = 2
ML_DSA_DIGEST_KEYS = 8
ML_DSA_DIGEST_SIGNATURES = 24
# Numbers n of further digest messages ("... digest vector #n") whose
# deterministic signature by key 0 takes a rare path. They were found by
# running copies of the Dart implementation with one comparison changed next
# to the original over n = 24, 25, ... and keeping the first n where the
# output differed (for the two hint shapes: the first n whose signature has
# that hint). OpenSSL then provides the expected signature here.
#
#   z_norm_at_bound:            an attempt is rejected with max |z| = gamma1 - beta exactly
#   r0_norm_at_bound:           an attempt is rejected with max |LowBits(w - c*s2)| = gamma2 - beta exactly
#   hint_weight_above_omega:    an attempt is rejected because the hint has more than omega ones
#   hint_weight_equals_omega:   the signature's hint has exactly omega ones (no padding)
#   decompose_r0_equals_gamma2: Decompose meets r mod 2*gamma2 = gamma2, the edge of mod+-
#   low_bits_corner_case:       the r - r0 = q - 1 corner of Decompose decides an r0 rejection
#   empty_hint_polynomial:      one polynomial of the signature's hint has no ones
ML_DSA_EDGE_MESSAGES = {
    "ML-DSA-65": {
        199: "z_norm_at_bound",
        215: "hint_weight_above_omega",
        251: "hint_weight_equals_omega",
        252: "r0_norm_at_bound",
        586: "decompose_r0_equals_gamma2",
        720: "empty_hint_polynomial",
        1944: "low_bits_corner_case",
    },
    "ML-DSA-87": {
        31: "hint_weight_equals_omega",
        45: "hint_weight_above_omega",
        97: "z_norm_at_bound",
        113: "r0_norm_at_bound",
        125: "empty_hint_polynomial",
        197: "decompose_r0_equals_gamma2",
        11271: "low_bits_corner_case",
    },
}


def test_bytes(label, length=32):
    """Reproducible test bytes: SHAKE256 of a readable label."""
    return hashlib.shake_256(("examples_shared " + label).encode()).digest(length)


def der_children(buf):
    """Splits concatenated DER TLVs into (tag, contents) pairs."""
    out = []
    i = 0
    while i < len(buf):
        n, start = read_len(buf, i + 1)
        out.append((buf[i], buf[start : start + n]))
        i = start + n
    return out


def ml_dsa_raw_public_key(spki):
    """The BIT STRING contents of a SubjectPublicKeyInfo."""
    ((_, body),) = der_children(spki)
    _algorithm, (tag, bits) = der_children(body)
    assert tag == 0x03 and bits[0] == 0
    return bits[1:]


def ml_dsa_expanded_private_key(pkcs8, seed):
    """The FIPS 204 `sk` from OpenSSL's default PKCS#8 form, `both { seed, expandedKey }`."""
    ((_, body),) = der_children(pkcs8)
    _version, _algorithm, (tag, private_key) = der_children(body)[:3]
    assert tag == 0x04
    ((tag, both),) = der_children(private_key)
    assert tag == 0x30, "expected the seed-priv private key format"
    (_, key_seed), (_, expanded) = der_children(both)
    assert key_seed == seed
    return expanded


def main_ml_dsa():
    out = {
        "generator": "tool/gen_vectors.py ml-dsa (" + run("version").decode().strip() + ")",
        "parameterSets": {},
    }
    with tempfile.TemporaryDirectory() as tmp:
        def path(name):
            return os.path.join(tmp, name)

        def keygen(label, seed):
            """Returns (private key file, raw public key, expanded private key, SPKI)."""
            name = path(f"{label}-{seed.hex()[:16]}.pem")
            run("genpkey", "-algorithm", label, "-pkeyopt", "hexseed:" + seed.hex(), "-out", name)
            run("pkey", "-in", name, "-pubout", "-out", name + ".pub")
            spki = run("pkey", "-in", name, "-pubout", "-outform", "DER")
            secret = ml_dsa_expanded_private_key(run("pkey", "-in", name, "-outform", "DER"), seed)
            public = ml_dsa_raw_public_key(spki)
            assert (len(public), len(secret)) == ML_DSA_SETS[label][:2]
            return name, public, secret, spki

        def sign(label, key, message, context=b"", randomness=None):
            """Signs deterministically (rnd = 32 zero bytes) unless `randomness` is given."""
            with open(path("msg.bin"), "wb") as f:
                f.write(message)
            ctx = ["-pkeyopt", "hexcontext-string:" + context.hex()] if context else []
            rnd = "deterministic:1" if randomness is None else "hextest-entropy:" + randomness.hex()
            sig = run("pkeyutl", "-sign", "-inkey", key, "-in", path("msg.bin"), "-pkeyopt", rnd, *ctx)
            assert len(sig) == ML_DSA_SETS[label][2]
            with open(path("sig.bin"), "wb") as f:
                f.write(sig)
            verified = run(
                "pkeyutl", "-verify", "-pubin", "-inkey", key + ".pub", "-in", path("msg.bin"),
                "-sigfile", path("sig.bin"), *ctx,
            )
            assert b"Signature Verified Successfully" in verified
            return sig

        for label in ML_DSA_SETS:
            # Key 0 uses the seed 00 01 .. 1f; the others are derived from a label.
            seeds = [bytes(range(32))] + [
                test_bytes(f"{label} seed {i}") for i in range(1, ML_DSA_FULL_KEYS + ML_DSA_DIGEST_KEYS)
            ]
            keys = [keygen(label, seed) for seed in seeds]
            cases = [
                # (name, key index, message, context, randomness)
                ("deterministic", 0, ML_DSA_MESSAGE, b"", None),
                ("deterministic_context", 0, ML_DSA_MESSAGE, ML_DSA_CONTEXT, None),
                ("deterministic_max_context", 0, test_bytes(f"{label} long message", 1000),
                 test_bytes(f"{label} long context", 255), None),
                ("deterministic_empty_message", 0, b"", b"", None),
                ("explicit_randomness", 0, ML_DSA_MESSAGE, ML_DSA_CONTEXT, test_bytes(f"{label} rnd")),
                ("deterministic_second_key", 1, ML_DSA_MESSAGE, b"", None),
            ]
            signature_digests = []
            edge_messages = ML_DSA_EDGE_MESSAGES[label]
            for i in [*range(ML_DSA_DIGEST_SIGNATURES), *edge_messages]:
                message = f"examples_shared {label} digest vector #{i}".encode()
                context = ML_DSA_CONTEXT if i % 3 == 2 and i not in edge_messages else b""
                sig = sign(label, keys[0][0], message, context)
                signature_digests.append({
                    "message": b64(message),
                    "context": b64(context),
                    "signatureSha256": hashlib.sha256(sig).hexdigest(),
                    # null: an ordinary message
                    "exercises": edge_messages.get(i),
                })
            out["parameterSets"][label] = {
                "keys": [
                    {"seed": b64(seed), "publicKey": b64(public), "secretKey": b64(secret), "spki": b64(spki)}
                    for seed, (_, public, secret, spki) in list(zip(seeds, keys))[:ML_DSA_FULL_KEYS]
                ],
                "signatures": [
                    {
                        "name": name,
                        "key": key,
                        "message": b64(message),
                        "context": b64(context),
                        # null: the deterministic variant (rnd = 32 zero bytes)
                        "randomness": None if randomness is None else b64(randomness),
                        "signature": b64(sign(label, keys[key][0], message, context, randomness)),
                    }
                    for name, key, message, context, randomness in cases
                ],
                "keyDigests": [
                    {
                        "seed": b64(seed),
                        "publicKeySha256": hashlib.sha256(public).hexdigest(),
                        "secretKeySha256": hashlib.sha256(secret).hexdigest(),
                    }
                    for seed, (_, public, secret, _) in list(zip(seeds, keys))[ML_DSA_FULL_KEYS:]
                ],
                # Deterministic signatures by key 0.
                "signatureDigests": signature_digests,
            }
    write_json(os.path.join(ML_DSA_DIR, "openssl_vectors.json"), out)


ACVP_REPOSITORY = "https://github.com/usnistgov/ACVP-Server"
ACVP_FILES = {
    mode: f"ML-DSA-{mode}-FIPS204/internalProjection.json" for mode in ("keyGen", "sigGen", "sigVer")
}
ACVP_KEYGEN_CASES = 2


def main_ml_dsa_acvp(source_dir, commit):
    """Keeps a few ML-DSA-65/-87 cases of the external, pure (not pre-hash) interface.

    Upstream field names and hex encoding are preserved; `tgId` / `tcId`
    identify each case in the source files.
    """
    def load(mode):
        with open(os.path.join(source_dir, ACVP_FILES[mode]), "rb") as f:
            raw = f.read()
        doc = json.loads(raw)
        assert (doc["algorithm"], doc["mode"], doc["revision"]) == ("ML-DSA", mode, "FIPS204")
        return doc, hashlib.sha256(raw).hexdigest()

    def groups(doc):
        for group in doc["testGroups"]:
            if group["parameterSet"] not in ML_DSA_SETS:
                continue
            if "signatureInterface" in group and (
                group["signatureInterface"] != "external" or group["preHash"] != "pure" or group["externalMu"]
            ):
                continue
            yield group

    def trimmed(group, tests, fields):
        kept = {k: v for k, v in group.items() if k != "tests"}
        kept["tests"] = [{k: t[k] for k in fields if k in t} for t in sorted(tests, key=lambda t: t["tcId"])]
        return kept

    def by_message_length(tests):
        return sorted(tests, key=lambda t: (len(t["message"]), t["tcId"]))

    out = {"source": {"repository": ACVP_REPOSITORY, "commit": commit, "files": {}}}

    doc, digest = load("keyGen")
    out["source"]["files"]["gen-val/json-files/" + ACVP_FILES["keyGen"]] = {"sha256": digest}
    out["keyGen"] = [
        trimmed(group, group["tests"][:ACVP_KEYGEN_CASES], ("tcId", "seed", "pk", "sk")) for group in groups(doc)
    ]

    # Deterministic groups: the empty-context case and the two shortest
    # messages. Groups with explicit randomness (`rnd`): the shortest message.
    doc, digest = load("sigGen")
    out["source"]["files"]["gen-val/json-files/" + ACVP_FILES["sigGen"]] = {"sha256": digest}
    out["sigGen"] = []
    for group in groups(doc):
        tests = by_message_length(group["tests"])
        if group["deterministic"]:
            empty_context = [t for t in tests if t["context"] == ""][:1]
            keep = empty_context + [t for t in tests if t not in empty_context][:2]
        else:
            keep = tests[:1]
        out["sigGen"].append(trimmed(group, keep, ("tcId", "sk", "message", "context", "rnd", "signature")))

    # Per group, the shortest message for every distinct `reason` (one valid
    # signature and each kind of failure the file offers).
    doc, digest = load("sigVer")
    out["source"]["files"]["gen-val/json-files/" + ACVP_FILES["sigVer"]] = {"sha256": digest}
    out["sigVer"] = []
    for group in groups(doc):
        keep = {}
        for test in by_message_length(group["tests"]):
            keep.setdefault(test["reason"], test)
        out["sigVer"].append(trimmed(
            group, keep.values(), ("tcId", "testPassed", "reason", "pk", "message", "context", "signature"),
        ))

    write_json(os.path.join(ML_DSA_DIR, "acvp_vectors.json"), out)


def write_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write("\n")
    print("wrote", os.path.normpath(path))


if __name__ == "__main__":
    if MODE == "ml-dsa":
        main_ml_dsa()
    elif MODE == "ml-dsa-acvp":
        if len(ARGS) != 2:
            sys.exit("usage: python3 -I tool/gen_vectors.py ml-dsa-acvp <json-files dir> <commit hash>")
        main_ml_dsa_acvp(*ARGS)
    else:
        main()

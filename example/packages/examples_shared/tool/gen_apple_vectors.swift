// Generates Apple ECIES and RSA-OAEP test vectors with the Security
// framework, using the exact algorithms the plugin's iOS/macOS code uses:
//   - .eciesEncryptionStandardX963SHA256AESGCM (Secure Enclave EC keys)
//   - .rsaEncryptionOAEPSHA256                  (wrapped RSA keys)
// Software keys are used (no Secure Enclave), so the private keys can be
// exported for the Dart tests. The algorithms are identical.
//
// The ml-dsa modes use CryptoKit's software MLDSA65 / MLDSA87 (macOS 26+),
// the same FIPS 204 algorithm the Secure Enclave keys implement. Keys come
// from fixed 32-byte seeds, so the public keys are reproducible; CryptoKit
// always signs with fresh randomness ("hedged"), so its signatures change on
// every run and are verify-only vectors.
//
// Usage (macOS):
//   swift tool/gen_apple_vectors.swift > test/fixtures/vectors/apple_vectors.json
//   swift tool/gen_apple_vectors.swift decrypt-ecies <x963PrivateKeyHex> <payloadBase64>
//   swift tool/gen_apple_vectors.swift decrypt-oaep <pkcs1PrivateKeyBase64> <payloadBase64>
//   swift tool/gen_apple_vectors.swift ml-dsa > test/fixtures/ml_dsa/apple_vectors.json
//   swift tool/gen_apple_vectors.swift ml-dsa-public-key <ML-DSA-65|ML-DSA-87> <seedBase64>
//   swift tool/gen_apple_vectors.swift ml-dsa-sign <ML-DSA-65|ML-DSA-87> <seedBase64> <messageBase64> [contextBase64]
//   swift tool/gen_apple_vectors.swift ml-dsa-verify <ML-DSA-65|ML-DSA-87> <publicKeyBase64> <messageBase64> <signatureBase64> [contextBase64]
// The decrypt modes cross-check ciphertexts produced by the Dart code.
// ml-dsa-verify prints "valid" or "invalid" (exit status 0 or 1); it and the
// other single-operation ml-dsa modes are driven by tool/cross_check_ml_dsa.dart.

import CryptoKit
import Foundation
import Security

func fail(_ message: String) -> Never {
    FileHandle.standardError.write((message + "\n").data(using: .utf8)!)
    exit(1)
}

func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

func fromHex(_ s: String) -> Data {
    var data = Data()
    var index = s.startIndex
    while index < s.endIndex {
        let next = s.index(index, offsetBy: 2)
        data.append(UInt8(s[index..<next], radix: 16)!)
        index = next
    }
    return data
}

func makeKey(type: CFString, bits: Int) -> SecKey {
    let attributes: [String: Any] = [
        kSecAttrKeyType as String: type,
        kSecAttrKeySizeInBits as String: bits,
    ]
    var error: Unmanaged<CFError>?
    guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
        fail("key generation failed: \(error!.takeRetainedValue())")
    }
    return key
}

func export(_ key: SecKey) -> Data {
    var error: Unmanaged<CFError>?
    guard let data = SecKeyCopyExternalRepresentation(key, &error) as Data? else {
        fail("export failed: \(error!.takeRetainedValue())")
    }
    return data
}

func importKey(_ data: Data, type: CFString, keyClass: CFString) -> SecKey {
    let attributes: [String: Any] = [
        kSecAttrKeyType as String: type,
        kSecAttrKeyClass as String: keyClass,
    ]
    var error: Unmanaged<CFError>?
    guard let key = SecKeyCreateWithData(data as CFData, attributes as CFDictionary, &error) else {
        fail("import failed: \(error!.takeRetainedValue())")
    }
    return key
}

func encrypt(_ key: SecKey, _ algorithm: SecKeyAlgorithm, _ plaintext: Data) -> Data {
    var error: Unmanaged<CFError>?
    guard let data = SecKeyCreateEncryptedData(key, algorithm, plaintext as CFData, &error) as Data? else {
        fail("encrypt failed: \(error!.takeRetainedValue())")
    }
    return data
}

func decrypt(_ key: SecKey, _ algorithm: SecKeyAlgorithm, _ ciphertext: Data) -> Data {
    var error: Unmanaged<CFError>?
    guard let data = SecKeyCreateDecryptedData(key, algorithm, ciphertext as CFData, &error) as Data? else {
        fail("decrypt failed: \(error!.takeRetainedValue())")
    }
    return data
}

// MLDSA65 and MLDSA87 share no protocol in CryptoKit; these two give the
// generator one code path for both.
@available(macOS 26.0, *)
protocol MLDSAPublicKey {
    init<D: DataProtocol>(rawRepresentation: D) throws
    var rawRepresentation: Data { get }
    func isValidSignature<S: DataProtocol, D: DataProtocol>(_ signature: S, for data: D) -> Bool
    func isValidSignature<S: DataProtocol, D: DataProtocol, C: DataProtocol>(
        _ signature: S, for data: D, context: C) -> Bool
}

@available(macOS 26.0, *)
protocol MLDSAPrivateKey {
    associatedtype Public: MLDSAPublicKey
    init<D: DataProtocol>(seedRepresentation: D, publicKey: Public?) throws
    var publicKey: Public { get }
    func signature<D: DataProtocol>(for data: D) throws -> Data
    func signature<D: DataProtocol, C: DataProtocol>(for data: D, context: C) throws -> Data
}

@available(macOS 26.0, *)
extension MLDSA65.PublicKey: MLDSAPublicKey {}
@available(macOS 26.0, *)
extension MLDSA65.PrivateKey: MLDSAPrivateKey {}
@available(macOS 26.0, *)
extension MLDSA87.PublicKey: MLDSAPublicKey {}
@available(macOS 26.0, *)
extension MLDSA87.PrivateKey: MLDSAPrivateKey {}

/// One parameter set's operations on plain bytes. A nil context means the
/// API without a context argument (equivalent to an empty context).
@available(macOS 26.0, *)
struct MLDSAOperations {
    let publicKey: (_ seed: Data) -> Data
    let sign: (_ seed: Data, _ message: Data, _ context: Data?) -> Data
    let verify: (_ publicKey: Data, _ message: Data, _ signature: Data, _ context: Data?) -> Bool

    init<Key: MLDSAPrivateKey>(_: Key.Type) {
        func key(_ seed: Data) -> Key {
            guard let key = try? Key(seedRepresentation: seed, publicKey: nil) else {
                fail("ML-DSA key generation from the seed failed")
            }
            return key
        }
        publicKey = { key($0).publicKey.rawRepresentation }
        sign = { seed, message, context in
            let signature = context.map { try? key(seed).signature(for: message, context: $0) }
                ?? (try? key(seed).signature(for: message))
            guard let signature else { fail("ML-DSA signing failed") }
            return signature
        }
        verify = { publicKey, message, signature, context in
            guard let key = try? Key.Public(rawRepresentation: publicKey) else { return false }
            if let context { return key.isValidSignature(signature, for: message, context: context) }
            return key.isValidSignature(signature, for: message)
        }
    }

    static func named(_ name: String) -> MLDSAOperations {
        switch name {
        case "ML-DSA-65": return MLDSAOperations(MLDSA65.PrivateKey.self)
        case "ML-DSA-87": return MLDSAOperations(MLDSA87.PrivateKey.self)
        default: fail("unknown parameter set \(name): use ML-DSA-65 or ML-DSA-87")
        }
    }
}

func fromBase64(_ s: String) -> Data {
    guard let data = Data(base64Encoded: s) else { fail("invalid base64 argument") }
    return data
}

/// Reproducible test bytes: SHA-256 of a readable label, repeated with a
/// counter until `count` bytes are filled.
func testBytes(_ label: String, count: Int = 32) -> Data {
    var out = Data()
    var counter = 0
    while out.count < count {
        out.append(contentsOf: SHA256.hash(data: "examples_shared \(label) \(counter)".data(using: .utf8)!))
        counter += 1
    }
    return out.prefix(count)
}

@available(macOS 26.0, *)
func mlDsaVectors() -> [String: Any] {
    let message = "biometric_signature: ML-DSA verification vector".data(using: .utf8)!
    var parameterSets: [String: Any] = [:]
    for name in ["ML-DSA-65", "ML-DSA-87"] {
        let ops = MLDSAOperations.named(name)
        // Key 0 uses the seed 00 01 .. 1f (also key 0 of the OpenSSL vectors).
        let seeds = [Data(0..<32), testBytes("\(name) apple seed 1"), testBytes("\(name) apple seed 2")]
        let cases: [(name: String, key: Int, message: Data, context: Data?)] = [
            ("no_context", 0, message, nil),
            ("context", 0, message, "examples_shared".data(using: .utf8)!),
            ("empty_message", 1, Data(), nil),
            ("max_context", 1, testBytes("\(name) long message", count: 1000),
             testBytes("\(name) long context", count: 255)),
        ]
        parameterSets[name] = [
            "keys": seeds.map {
                ["seed": $0.base64EncodedString(), "publicKey": ops.publicKey($0).base64EncodedString()]
            },
            "signatures": cases.map { c -> [String: Any] in
                let signature = ops.sign(seeds[c.key], c.message, c.context)
                precondition(ops.verify(ops.publicKey(seeds[c.key]), c.message, signature, c.context))
                return [
                    "name": c.name,
                    "key": c.key,
                    "message": c.message.base64EncodedString(),
                    "context": (c.context ?? Data()).base64EncodedString(),
                    "signature": signature.base64EncodedString(),
                ]
            },
        ]
    }
    let os = ProcessInfo.processInfo.operatingSystemVersion
    return [
        "generator": "tool/gen_apple_vectors.swift ml-dsa (CryptoKit, macOS "
            + "\(os.majorVersion).\(os.minorVersion).\(os.patchVersion))",
        "parameterSets": parameterSets,
    ]
}

func printJson(_ object: [String: Any]) {
    let json = try! JSONSerialization.data(
        withJSONObject: object, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
    print(String(data: json, encoding: .utf8)!)
}

let ecies = SecKeyAlgorithm.eciesEncryptionStandardX963SHA256AESGCM
let oaep = SecKeyAlgorithm.rsaEncryptionOAEPSHA256
let args = CommandLine.arguments

if args.count == 4 && args[1] == "decrypt-ecies" {
    let key = importKey(fromHex(args[2]), type: kSecAttrKeyTypeECSECPrimeRandom, keyClass: kSecAttrKeyClassPrivate)
    let plain = decrypt(key, ecies, Data(base64Encoded: args[3])!)
    print(String(data: plain, encoding: .utf8) ?? "<non-UTF-8 \(hex(plain))>")
    exit(0)
}
if args.count == 4 && args[1] == "decrypt-oaep" {
    let key = importKey(Data(base64Encoded: args[2])!, type: kSecAttrKeyTypeRSA, keyClass: kSecAttrKeyClassPrivate)
    let plain = decrypt(key, oaep, Data(base64Encoded: args[3])!)
    print(String(data: plain, encoding: .utf8) ?? "<non-UTF-8 \(hex(plain))>")
    exit(0)
}
if args.count >= 2 && args[1].hasPrefix("ml-dsa") {
    guard #available(macOS 26.0, *) else { fail("ML-DSA needs macOS 26 or later") }
    switch (args[1], args.count) {
    case ("ml-dsa", 2):
        printJson(mlDsaVectors())
    case ("ml-dsa-public-key", 4):
        print(MLDSAOperations.named(args[2]).publicKey(fromBase64(args[3])).base64EncodedString())
    case ("ml-dsa-sign", 5), ("ml-dsa-sign", 6):
        let context = args.count == 6 ? fromBase64(args[5]) : nil
        let signature = MLDSAOperations.named(args[2]).sign(fromBase64(args[3]), fromBase64(args[4]), context)
        print(signature.base64EncodedString())
    case ("ml-dsa-verify", 6), ("ml-dsa-verify", 7):
        let context = args.count == 7 ? fromBase64(args[6]) : nil
        let valid = MLDSAOperations.named(args[2]).verify(
            fromBase64(args[3]), fromBase64(args[4]), fromBase64(args[5]), context)
        print(valid ? "valid" : "invalid")
        exit(valid ? 0 : 1)
    default:
        fail("unknown arguments")
    }
    exit(0)
}
if args.count != 1 { fail("unknown arguments") }

let plaintext = "Sealed for the Secure Enclave: ECIES test vector \u{1F510}"
let ecKey = makeKey(type: kSecAttrKeyTypeECSECPrimeRandom, bits: 256)
let ecPublic = SecKeyCopyPublicKey(ecKey)!
let eciesPayload = encrypt(ecPublic, ecies, plaintext.data(using: .utf8)!)
precondition(decrypt(ecKey, ecies, eciesPayload) == plaintext.data(using: .utf8)!)

let oaepPlaintext = "RSA-OAEP SHA-256 / MGF1-SHA-256 test vector"
let rsaKey = makeKey(type: kSecAttrKeyTypeRSA, bits: 2048)
let rsaPublic = SecKeyCopyPublicKey(rsaKey)!
let oaepPayload = encrypt(rsaPublic, oaep, oaepPlaintext.data(using: .utf8)!)
precondition(decrypt(rsaKey, oaep, oaepPayload) == oaepPlaintext.data(using: .utf8)!)

let output: [String: Any] = [
    "generator": "tool/gen_apple_vectors.swift",
    "ecies": [
        "algorithm": "eciesEncryptionStandardX963SHA256AESGCM",
        // 04 || X || Y || D (SecKeyCopyExternalRepresentation of the private key)
        "privateKeyX963": hex(export(ecKey)),
        "publicKeyX963": hex(export(ecPublic)),
        "plaintext": plaintext,
        "payload": eciesPayload.base64EncodedString(),
    ],
    "rsaOaep": [
        "algorithm": "rsaEncryptionOAEPSHA256",
        // PKCS#1 RSAPrivateKey DER
        "privateKeyPkcs1": export(rsaKey).base64EncodedString(),
        "plaintext": oaepPlaintext,
        "payload": oaepPayload.base64EncodedString(),
    ],
]
let json = try! JSONSerialization.data(withJSONObject: output, options: [.prettyPrinted, .sortedKeys])
print(String(data: json, encoding: .utf8)!)

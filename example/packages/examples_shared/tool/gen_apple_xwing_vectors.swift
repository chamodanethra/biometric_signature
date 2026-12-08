// Generates X-Wing HPKE test vectors with CryptoKit (macOS 26 or newer), using
// exactly what the plugin's iOS/macOS code uses on iOS 26+ / macOS 26+:
//   - XWingMLKEM768X25519.PrivateKey(seedRepresentation:publicKey:)
//   - HPKE with .XWingMLKEM768X25519_SHA256_AES_GCM_256, base mode
// A payload is the encapsulated key followed by the ciphertext.
//
// Usage (macOS):
//   swift tool/gen_apple_xwing_vectors.swift > test/fixtures/xwing/apple_vectors.json
//   swift tool/gen_apple_xwing_vectors.swift open <seedHex> <infoHex|-> <payloadHex>
// The open mode prints the plaintext as hex (or "-" when it is empty): it
// cross-checks payloads sealed by the Dart code and the other generators.
// The seeds are fixed test data, not secrets.

import CryptoKit
import Foundation

func fail(_ message: String) -> Never {
    FileHandle.standardError.write((message + "\n").data(using: .utf8)!)
    exit(1)
}

func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

func fromHex(_ s: String) -> Data {
    if s == "-" { return Data() }
    var data = Data()
    var index = s.startIndex
    while index < s.endIndex {
        let next = s.index(index, offsetBy: 2)
        guard let byte = UInt8(s[index..<next], radix: 16) else { fail("Not hex: \(s)") }
        data.append(byte)
        index = next
    }
    return data
}

guard #available(macOS 26.0, *) else { fail("CryptoKit has X-Wing from macOS 26") }

let suite = HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256
let encapsulatedKeyLength = 1120

func privateKey(_ seed: Data) -> XWingMLKEM768X25519.PrivateKey {
    do {
        return try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: nil)
    } catch {
        fail("Not an X-Wing seed: \(error)")
    }
}

let arguments = CommandLine.arguments
if arguments.count == 5, arguments[1] == "open" {
    let key = privateKey(fromHex(arguments[2]))
    let payload = fromHex(arguments[4])
    guard payload.count >= encapsulatedKeyLength + 16 else { fail("Payload too short") }
    do {
        var recipient = try HPKE.Recipient(
            privateKey: key,
            ciphersuite: suite,
            info: fromHex(arguments[3]),
            encapsulatedKey: payload.prefix(encapsulatedKeyLength))
        let plaintext = try recipient.open(payload.dropFirst(encapsulatedKeyLength))
        print(plaintext.isEmpty ? "-" : hex(plaintext))
    } catch {
        fail("Open failed: \(error)")
    }
    exit(0)
}

let seedA = Data((0..<32).map { UInt8($0) })
let seedB = Data((0..<32).map { UInt8(255 - $0) })
let inputs: [(seed: Data, info: Data, plaintext: Data)] = [
    (seedA, Data(), Data("hello X-Wing".utf8)),
    (seedA, Data("biometric_signature/test".utf8), Data([0x00, 0xff, 0xfe, 0x80])),
    (seedB, Data(), Data()),
    (seedB, Data((0..<64).map { UInt8($0) }), Data((0..<300).map { UInt8(truncatingIfNeeded: $0 * 7) })),
]

var cases: [[String: String]] = []
for input in inputs {
    let key = privateKey(input.seed)
    // What the plugin relies on: the seed representation is the 32-byte
    // X-Wing seed, so a key made by one engine opens with the other.
    guard key.seedRepresentation == input.seed else { fail("seedRepresentation is not the X-Wing seed") }
    do {
        var sender = try HPKE.Sender(recipientKey: key.publicKey, ciphersuite: suite, info: input.info)
        let ciphertext = try sender.seal(input.plaintext)
        let encapsulated = sender.encapsulatedKey
        guard encapsulated.count == encapsulatedKeyLength else { fail("Unexpected encapsulated key length") }
        let sharedSecret = try key.decapsulate(encapsulated).withUnsafeBytes { Data($0) }
        cases.append([
            "seed": hex(input.seed),
            "publicKey": hex(key.publicKey.rawRepresentation),
            "info": hex(input.info),
            "plaintext": hex(input.plaintext),
            "payload": hex(encapsulated + ciphertext),
            "sharedSecret": hex(sharedSecret),
        ])
    } catch {
        fail("Seal failed: \(error)")
    }
}

let version = ProcessInfo.processInfo.operatingSystemVersion
let output: [String: Any] = [
    "generator": "tool/gen_apple_xwing_vectors.swift, CryptoKit of macOS \(version.majorVersion).\(version.minorVersion)",
    "suite": ["kem": 0x647a, "kdf": 1, "aead": 2],
    "cases": cases,
]
let json = try JSONSerialization.data(withJSONObject: output, options: [.prettyPrinted, .sortedKeys])
print(String(data: json, encoding: .utf8)!)

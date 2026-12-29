// Built by check_xwing_apple.sh against the plugin's Swift engine.
// The three AES-GCM fixture sets use the exact HPKE suite the plugin opens.
// hpke_pq_vectors.json uses ChaCha20-Poly1305 and is tested separately.
import Foundation

private struct CheckFailure: Error, CustomStringConvertible {
    let description: String
    init(_ message: String) { description = message }
}

private struct Fixtures: Decodable {
    let suite: [String: Int]
    let cases: [Vector]
}

private struct Vector: Decodable {
    let seed: Data
    let publicKey: Data
    let payload: Data
    let info: Data
    let plaintext: Data

    func check() throws {
        guard seed.count == XWingFormat.seedLength, publicKey.count == XWingFormat.publicKeyLength,
              payload.count == XWingFormat.minimumPayloadLength + plaintext.count else {
            throw CheckFailure("Invalid fixture lengths")
        }
        guard try XWingEngine.publicKey(seed: seed) == publicKey else {
            throw CheckFailure("Derived a different public key")
        }
        func open(_ key: Data, _ ciphertext: Data, _ context: Data) throws -> Data {
            try XWingEngine.open(seed: seed, expectedPublicKey: key, payload: ciphertext, info: context)
        }
        guard try open(publicKey, payload, info) == plaintext else {
            throw CheckFailure("Unexpected plaintext")
        }
        do {
            _ = try open(publicKey, payload, info + Data([1]))
            throw CheckFailure("Accepted a different HPKE info")
        } catch XWingError.payloadRejected {}
        var modified = payload
        modified[modified.count - 1] ^= 1
        do {
            _ = try open(publicKey, modified, info)
            throw CheckFailure("Accepted a modified authentication tag")
        } catch XWingError.payloadRejected {}
        var otherKey = publicKey
        otherKey[0] ^= 1
        do {
            _ = try open(otherKey, payload, info)
            throw CheckFailure("Accepted a mismatched public key")
        } catch XWingError.keyMismatch {}
    }
}

@main
struct CheckXWingApple {
    static func main() {
        do {
            try run()
        } catch {
            FileHandle.standardError.write(Data("Apple X-Wing check failed: \(error)\n".utf8))
            exit(1)
        }
    }

    static func run() throws {
        guard CommandLine.arguments.count == 3 else {
            throw CheckFailure("Expected engine name and fixture directory")
        }
        let expected = CommandLine.arguments[1]
        guard XWingEngine.isAvailable, XWingEngine.engineName == expected else {
            throw CheckFailure("Expected \(expected), got \(XWingEngine.engineName)")
        }
        let directory = URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true)
        let decoder = JSONDecoder()
        decoder.dataDecodingStrategy = .custom { decoder in
            let text = try decoder.singleValueContainer().decode(String.self)
            guard text.count.isMultiple(of: 2) else { throw CheckFailure("Odd hex length") }
            var data = Data()
            var index = text.startIndex
            while index < text.endIndex {
                let end = text.index(index, offsetBy: 2)
                guard let byte = UInt8(text[index..<end], radix: 16) else {
                    throw CheckFailure("Invalid hex")
                }
                data.append(byte)
                index = end
            }
            return data
        }

        var count = 0
        for source in ["apple", "go", "bouncy_castle"] {
            let url = directory.appendingPathComponent("\(source)_vectors.json")
            let fixtures = try decoder.decode(Fixtures.self, from: Data(contentsOf: url))
            guard fixtures.suite == ["kem": 0x647a, "kdf": 1, "aead": 2],
                  fixtures.cases.count == 4 else {
                throw CheckFailure("\(source) has an unexpected suite or case count")
            }
            for (index, vector) in fixtures.cases.enumerated() {
                do { try vector.check() }
                catch { throw CheckFailure("\(source) case \(index): \(error)") }
                count += 1
            }
        }
        // Verify SecureMemory zeroizes owned copies and HPKEKeys.baseNonce is exact-length.
        let original = Data([0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04])
        var copied = SecureMemory.ownedCopy(of: original)
        SecureMemory.zero(&copied)
        guard copied == Data(count: original.count), original[0] == 0xDE else {
            throw CheckFailure("SecureMemory zero/ownedCopy mismatch")
        }
        var bytes: [UInt8] = [1, 2, 3, 4]
        SecureMemory.zero(&bytes)
        guard bytes == [0, 0, 0, 0] else {
            throw CheckFailure("SecureMemory.zero([UInt8]) failed")
        }
        #if BSIG_XWING_PORTABLE
        var output = [UInt8](repeating: 0xA5, count: Int(BSIG_XWING_SHARED_SECRET_BYTES))
        guard bsig_xwing_decapsulate(nil, nil, nil, &output) == BSIG_XWING_ERR_INTERNAL,
              output.allSatisfy({ $0 == 0 }) else {
            throw CheckFailure("Invalid input must clear the X-Wing output buffer")
        }
        var hpke = HPKEKeys(
            sharedSecret: Data(repeating: 0x11, count: 32),
            info: Data("hygiene".utf8)
        )
        guard hpke.baseNonce.startIndex == 0, hpke.baseNonce.count == 12 else {
            throw CheckFailure("HPKEKeys.baseNonce must be an independent 0-based buffer")
        }
        hpke.wipe()
        guard hpke.key == Data(count: 32), hpke.baseNonce == Data(count: 12) else {
            throw CheckFailure("HPKEKeys.wipe failed")
        }
        #endif

        print("\(expected) passed \(count) X-Wing vectors plus wrong-info, modified-tag and mismatched-key checks")
    }
}

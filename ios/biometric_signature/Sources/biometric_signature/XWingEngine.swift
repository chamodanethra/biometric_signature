import CryptoKit
import Darwin
import Foundation
import Security

/// Best-effort in-memory zeroization backed by C11 `memset_s`, which is
/// immune to dead-store elimination. Swift `Data` is copy-on-write and
/// OS-returned immutable `CFData` buffers may still hold copies outside our
/// control; callers should use `ownedCopy(of:)` before wiping bridged data.
enum SecureMemory {
    static func zero(_ bytes: inout [UInt8]) {
        bytes.withUnsafeMutableBytes { buffer in
            guard let base = buffer.baseAddress, buffer.count > 0 else { return }
            _ = memset_s(base, buffer.count, 0, buffer.count)
        }
    }

    static func zero(_ data: inout Data) {
        guard !data.isEmpty else { return }
        data.withUnsafeMutableBytes { buffer in
            guard let base = buffer.baseAddress, buffer.count > 0 else { return }
            _ = memset_s(base, buffer.count, 0, buffer.count)
        }
    }

    /// Copies `source` into a uniquely-owned mutable `Data` buffer so `zero`
    /// cannot be defeated by copy-on-write sharing with a bridged `CFData`.
    static func ownedCopy(of source: Data) -> Data {
        var copy = Data(count: source.count)
        if !source.isEmpty {
            copy.withUnsafeMutableBytes { dst in
                source.withUnsafeBytes { src in
                    guard let dstBase = dst.baseAddress, let srcBase = src.baseAddress else { return }
                    memcpy(dstBase, srcBase, source.count)
                }
            }
        }
        return copy
    }
}

// With Swift Package Manager the C code is a target of its own. With CocoaPods
// it is part of this module, and its header comes through the umbrella header.
#if BSIG_XWING_PORTABLE && canImport(biometric_signature_xwing)
import biometric_signature_xwing
#endif

// X-Wing decryption keys (`DecryptionAlgorithm.xWing`).
//
// X-Wing is ML-KEM-768 and X25519 combined (draft-connolly-cfrg-xwing-kem-11):
// a ciphertext stays confidential as long as either of the two holds. Senders
// use it through HPKE (RFC 9180), base mode, with HKDF-SHA256 and AES-256-GCM,
// and send the encapsulated key followed by the ciphertext.
//
// No Secure Enclave holds X-Wing keys, so a key is a 32-byte seed:
//
// - The Keychain applies the signing key's authentication policy at rest.
//   A non-interactive key can be read without a prompt.
//   Nothing that protects it is public-key cryptography: wrapping it with the
//   Secure Enclave's P-256 key, as the RSA keys are, would put the algorithm
//   X-Wing is meant to outlast in front of it.
// - The seed is in this process at creation and while decrypting.
//   Clearing local Data buffers is best effort because copies may exist.
//
// The public key is a separate keychain item without access control, so
// describing a key never touches the seed.
//
// Use CryptoKit on iOS 26 / macOS 26 and later. Older deployments can
// opt into the portable C core. Both engines use the same seed format.

/// What an X-Wing key and its HPKE payloads measure.
enum XWingFormat {
    /// The decapsulation key: a seed.
    static let seedLength = 32
    /// The encapsulation key: the ML-KEM-768 key, then the X25519 key.
    static let publicKeyLength = 1216
    /// HPKE's encapsulated key: the ML-KEM-768 ciphertext, then the sender's
    /// X25519 key.
    static let encapsulatedKeyLength = 1120
    static let sharedSecretLength = 32
    /// The AES-GCM tag that ends every payload.
    static let tagLength = 16
    /// The shortest payload there is: an encapsulated key and the tag of an
    /// empty plaintext.
    static let minimumPayloadLength = encapsulatedKeyLength + tagLength

    /// What precedes the raw key in an X-Wing SubjectPublicKeyInfo:
    /// `SEQUENCE { SEQUENCE { OID 1.3.6.1.4.1.62253.25722 }, BIT STRING }`,
    /// with no algorithm parameters. The OID is the one the X-Wing draft
    /// assigns, and the one Bouncy Castle encodes X-Wing keys with.
    private static let subjectPublicKeyInfoPrefix: [UInt8] = [
        0x30, 0x82, 0x04, 0xD4,
        0x30, 0x0D,
        0x06, 0x0B, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xE6, 0x2D, 0x81, 0xC8, 0x7A,
        0x03, 0x82, 0x04, 0xC1, 0x00,
    ]

    /// A raw public key as an X.509 SubjectPublicKeyInfo, the encoding the
    /// plugin reports public keys in.
    static func subjectPublicKeyInfo(rawPublicKey: Data) -> Data {
        Data(subjectPublicKeyInfoPrefix) + rawPublicKey
    }
}

/// Why an X-Wing operation failed.
enum XWingError: Error, CustomStringConvertible {
    /// The system random number generator failed (`SecRandomCopyBytes` status).
    case randomnessUnavailable(OSStatus)
    /// The stored seed doesn't expand to the stored public key.
    case keyMismatch
    /// The payload wasn't sealed to this key with this `info`, or was modified.
    case payloadRejected
    /// An engine failed in a way that isn't the payload's fault.
    case engine(String)
    /// The key couldn't be stored.
    case storage(String)

    var description: String {
        switch self {
        case .randomnessUnavailable(let status):
            return "No secure random numbers available (\(status))"
        case .keyMismatch:
            return "The stored X-Wing seed does not belong to the stored public key"
        case .payloadRejected:
            return "The payload could not be decrypted: it was not sealed to this key with this info, or it was modified"
        case .engine(let message):
            return "The X-Wing engine failed (\(message))"
        case .storage(let message):
            return message
        }
    }
}

/// X-Wing and its HPKE suite, by whichever engine this device has.
enum XWingEngine {
    private enum Kind {
        /// CryptoKit's X-Wing and HPKE (iOS 26 / macOS 26).
        case cryptoKit
        /// The plugin's C core, with HPKE's key schedule in Swift.
        case core
    }

    /// The engine in use, or nil if none computes the right answers. Decided
    /// once per process: the first access runs the self-tests, which take a
    /// few milliseconds.
    private static let kind: Kind? = {
        #if BSIG_XWING_PORTABLE
        guard coreSelfTest() else { return nil }
        #endif
        #if compiler(>=6.2)
        if #available(iOS 26.0, macOS 26.0, *), !forceCore {
            return cryptoKitSelfTest() ? .cryptoKit : nil
        }
        #endif
        #if BSIG_XWING_PORTABLE
        return .core
        #else
        return nil
        #endif
    }()

    /// Whether X-Wing keys can be created and used here.
    static var isAvailable: Bool { kind != nil }

    #if DEBUG && BSIG_XWING_PORTABLE
    /// Lets a test run the C core on an OS whose CryptoKit has X-Wing, by
    /// starting the app with `BSIG_XWING_FORCE_CORE=1` in its environment.
    /// Debug builds only.
    private static let forceCore =
        ProcessInfo.processInfo.environment["BSIG_XWING_FORCE_CORE"] == "1"

    #else
    private static let forceCore = false
    #endif

    #if DEBUG
    /// Which engine is in use, for tests to assert on.
    static var engineName: String {
        switch kind {
        case .cryptoKit: return "CryptoKit"
        case .core: return "core"
        case nil: return "none"
        }
    }
    #endif

    /// Fresh random bytes from the system. Throws instead of ever returning
    /// anything less: a predictable seed is a public private key.
    private static func randomBytes(_ count: Int) throws -> Data {
        guard count > 0 else {
            throw XWingError.randomnessUnavailable(errSecParam)
        }
        var bytes = Data(count: count)
        let status = bytes.withUnsafeMutableBytes { buffer -> OSStatus in
            guard let base = buffer.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, count, base)
        }
        guard status == errSecSuccess else {
            SecureMemory.zero(&bytes)
            throw XWingError.randomnessUnavailable(status)
        }
        return bytes
    }

    /// A new seed. The caller clears it.
    static func generateSeed() throws -> Data {
        try randomBytes(XWingFormat.seedLength)
    }

    /// The raw public key of the key pair `seed` expands to.
    static func publicKey(seed: Data) throws -> Data {
        guard let kind else { throw XWingError.engine("unavailable") }
        #if compiler(>=6.2)
        if #available(iOS 26.0, macOS 26.0, *), kind == .cryptoKit {
            let publicKey = try cryptoKitPublicKey(seed: seed)
            #if BSIG_XWING_PORTABLE
            guard try corePublicKey(seed: seed) == publicKey else {
                throw XWingError.engine("the engines derive different public keys")
            }
            #endif
            return publicKey
        }
        #endif
        #if BSIG_XWING_PORTABLE
        return try corePublicKey(seed: seed)
        #else
        throw XWingError.engine("unavailable")
        #endif
    }

    /// Opens an HPKE `payload` sealed to the key pair `seed` expands to,
    /// which must be the one `expectedPublicKey` belongs to.
    ///
    /// Throws `XWingError.payloadRejected` for anything that is the payload's
    /// fault, with either engine: sealed to another key, with another `info`,
    /// or modified.
    static func open(seed: Data, expectedPublicKey: Data, payload: Data, info: Data) throws -> Data {
        guard let kind else { throw XWingError.engine("unavailable") }
        guard payload.count >= XWingFormat.minimumPayloadLength else {
            throw XWingError.payloadRejected
        }
        #if compiler(>=6.2)
        if #available(iOS 26.0, macOS 26.0, *), kind == .cryptoKit {
            return try cryptoKitOpen(
                seed: seed, expectedPublicKey: expectedPublicKey, payload: payload, info: info)
        }
        #endif
        #if BSIG_XWING_PORTABLE
        return try coreOpen(seed: seed, expectedPublicKey: expectedPublicKey, payload: payload, info: info)
        #else
        throw XWingError.engine("unavailable")
        #endif
    }

    // MARK: CryptoKit

    #if compiler(>=6.2)
    @available(iOS 26.0, macOS 26.0, *)
    private static func cryptoKitPublicKey(seed: Data) throws -> Data {
        try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: nil)
            .publicKey.rawRepresentation
    }

    @available(iOS 26.0, macOS 26.0, *)
    private static func cryptoKitOpen(seed: Data, expectedPublicKey: Data, payload: Data, info: Data) throws -> Data {
        // Derive from the seed independently of the stored public record.
        let key = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: nil)
        guard key.publicKey.rawRepresentation == expectedPublicKey else { throw XWingError.keyMismatch }
        do {
            var recipient = try HPKE.Recipient(
                privateKey: key,
                ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256,
                info: info,
                encapsulatedKey: payload.prefix(XWingFormat.encapsulatedKeyLength))
            return try recipient.open(payload.dropFirst(XWingFormat.encapsulatedKeyLength))
        } catch {
            // Decapsulation and authentication failures alike: the key is
            // sound, so it is the payload.
            throw XWingError.payloadRejected
        }
    }

    /// Check a known key even in platform-only builds. The SHA-256 digest
    /// comes from case 0 in examples_shared/test/fixtures/xwing/go_vectors.json.
    @available(iOS 26.0, macOS 26.0, *)
    private static func cryptoKitSelfTest() -> Bool {
        let seed = Data(0..<UInt8(XWingFormat.seedLength))
        let expected: [UInt8] = [
            0xc9, 0xa3, 0x56, 0x5f, 0xfd, 0xe4, 0xf7, 0x2b, 0x51, 0x66, 0x1b, 0xe3, 0x91, 0xee, 0x13, 0xe4,
            0x63, 0x78, 0xd7, 0xf0, 0x6d, 0xd5, 0xc8, 0xbf, 0x5a, 0xf9, 0xd2, 0xcf, 0xb5, 0xb8, 0x33, 0x6b,
        ]
        let info = Data("biometric_signature/self-test".utf8)
        let message = Data([0x00, 0xff, 0x58, 0x2d, 0x57, 0x69, 0x6e, 0x67])
        do {
            let publicKey = try cryptoKitPublicKey(seed: seed)
            guard SHA256.hash(data: publicKey).elementsEqual(expected) else { return false }
            var sender = try HPKE.Sender(
                recipientKey: try XWingMLKEM768X25519.PublicKey(rawRepresentation: publicKey),
                ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256,
                info: info)
            let ciphertext = try sender.seal(message)
            let payload = sender.encapsulatedKey + ciphertext
            let otherInfo = Data("biometric_signature/other".utf8)
            guard try cryptoKitOpen(seed: seed, expectedPublicKey: publicKey, payload: payload, info: info) == message,
                  (try? cryptoKitOpen(seed: seed, expectedPublicKey: publicKey, payload: payload, info: otherInfo)) == nil
            else { return false }
            #if BSIG_XWING_PORTABLE
            guard try corePublicKey(seed: seed) == publicKey,
                  try coreOpen(seed: seed, expectedPublicKey: publicKey, payload: payload, info: info) == message,
                  (try? coreOpen(seed: seed, expectedPublicKey: publicKey, payload: payload, info: otherInfo)) == nil
            else { return false }
            #endif
            return true
        } catch {
            return false
        }
    }
    #endif

    #if BSIG_XWING_PORTABLE
    // MARK: The C core

    private static func corePublicKey(seed: Data) throws -> Data {
        precondition(seed.count == XWingFormat.seedLength)
        var publicKey = Data(count: XWingFormat.publicKeyLength)
        let status = publicKey.withUnsafeMutableBytes { output in
            seed.withUnsafeBytes { seedBytes in
                bsig_xwing_public_key(
                    seedBytes.bindMemory(to: UInt8.self).baseAddress,
                    output.bindMemory(to: UInt8.self).baseAddress)
            }
        }
        guard status == BSIG_XWING_OK else { throw XWingError.engine("core \(status)") }
        return publicKey
    }

    private static func coreOpen(seed: Data, expectedPublicKey: Data, payload: Data, info: Data) throws -> Data {
        precondition(seed.count == XWingFormat.seedLength)
        guard expectedPublicKey.count == XWingFormat.publicKeyLength else { throw XWingError.keyMismatch }
        // Copies with their own, zero-based storage: `payload` may be a slice.
        let encapsulatedKey = Data(payload.prefix(XWingFormat.encapsulatedKeyLength))
        let sealed = Data(payload.dropFirst(XWingFormat.encapsulatedKeyLength))

        var sharedSecret = Data(count: XWingFormat.sharedSecretLength)
        defer { SecureMemory.zero(&sharedSecret) }
        let status = sharedSecret.withUnsafeMutableBytes { output in
            seed.withUnsafeBytes { seedBytes in
                expectedPublicKey.withUnsafeBytes { publicKeyBytes in
                    encapsulatedKey.withUnsafeBytes { ciphertextBytes in
                        bsig_xwing_decapsulate(
                            seedBytes.bindMemory(to: UInt8.self).baseAddress,
                            publicKeyBytes.bindMemory(to: UInt8.self).baseAddress,
                            ciphertextBytes.bindMemory(to: UInt8.self).baseAddress,
                            output.bindMemory(to: UInt8.self).baseAddress)
                    }
                }
            }
        }
        switch status {
        case BSIG_XWING_OK:
            break
        case BSIG_XWING_ERR_KEY_MISMATCH:
            throw XWingError.keyMismatch
        default:
            throw XWingError.engine("core \(status)")
        }

        var keys = HPKEKeys(sharedSecret: sharedSecret, info: info)
        defer { keys.wipe() }
        do {
            // The first (and only) message of a context: sequence number 0,
            // so the nonce is the base nonce itself.
            let box = try AES.GCM.SealedBox(
                nonce: AES.GCM.Nonce(data: keys.baseNonce),
                ciphertext: sealed.dropLast(XWingFormat.tagLength),
                tag: sealed.suffix(XWingFormat.tagLength))
            return try AES.GCM.open(box, using: SymmetricKey(data: keys.key))
        } catch {
            throw XWingError.payloadRejected
        }
    }

    /// The C core's own known-answer test, and one for the key schedule
    /// above it.
    private static func coreSelfTest() -> Bool {
        bsig_xwing_self_test() == BSIG_XWING_OK && HPKEKeys.passesKnownAnswerTest()
    }
    #endif
}

#if BSIG_XWING_PORTABLE
/// What HPKE's key schedule (RFC 9180, section 5.1) derives in base mode for
/// a KDF that is HKDF-SHA256: the AEAD key and the nonce of the first
/// message. Used by the C-core engine; CryptoKit's HPKE does this itself.
struct HPKEKeys {
    private(set) var key: Data
    private(set) var baseNonce: Data

    private static let kemID: UInt16 = 0x647a   // X-Wing
    private static let kdfID: UInt16 = 0x0001   // HKDF-SHA256
    private static let aeadID: UInt16 = 0x0002  // AES-256-GCM
    private static let keyLength = 32
    private static let nonceLength = 12

    /// The three identifiers go into every derivation, so two suites never
    /// share keys. `aeadID` is a parameter only so that the known-answer test
    /// can run a published vector of another suite.
    init(sharedSecret: Data, info: Data, aeadID: UInt16 = HPKEKeys.aeadID) {
        let suiteID = Data("HPKE".utf8) + Self.uint16(Self.kemID) + Self.uint16(Self.kdfID) + Self.uint16(aeadID)
        func labeledExtract(salt: Data, label: String, ikm: Data) -> Data {
            Self.hkdfExtract(salt: salt, ikm: Data("HPKE-v1".utf8) + suiteID + Data(label.utf8) + ikm)
        }
        func labeledExpand(prk: Data, label: String, context: Data, length: Int) -> Data {
            Self.hkdfExpand(
                prk: prk,
                info: Self.uint16(UInt16(length)) + Data("HPKE-v1".utf8) + suiteID + Data(label.utf8) + context,
                length: length)
        }
        // Base mode: no pre-shared key, so both of its inputs are empty.
        let context = Data([0x00])
            + labeledExtract(salt: Data(), label: "psk_id_hash", ikm: Data())
            + labeledExtract(salt: Data(), label: "info_hash", ikm: info)
        var secret = labeledExtract(salt: sharedSecret, label: "secret", ikm: Data())
        defer { SecureMemory.zero(&secret) }
        key = labeledExpand(prk: secret, label: "key", context: context, length: Self.keyLength)
        baseNonce = labeledExpand(prk: secret, label: "base_nonce", context: context, length: Self.nonceLength)
    }

    mutating func wipe() {
        SecureMemory.zero(&key)
        SecureMemory.zero(&baseNonce)
    }

    private static func uint16(_ value: UInt16) -> Data {
        Data([UInt8(value >> 8), UInt8(value & 0xff)])
    }

    private static func hmac(key: Data, data: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key)))
    }

    /// HKDF-Extract (RFC 5869). An empty salt stands for a string of zeros as
    /// long as the hash, as the RFC defines it.
    private static func hkdfExtract(salt: Data, ikm: Data) -> Data {
        hmac(key: salt.isEmpty ? Data(count: SHA256.byteCount) : salt, data: ikm)
    }

    /// HKDF-Expand (RFC 5869).
    private static func hkdfExpand(prk: Data, info: Data, length: Int) -> Data {
        var output = Data()
        var block = Data()
        defer {
            SecureMemory.zero(&block)
            SecureMemory.zero(&output)
        }
        var counter: UInt8 = 1
        while output.count < length {
            block = hmac(key: prk, data: block + info + Data([counter]))
            output.append(block)
            counter += 1
        }
        // Copy into an independent exact-length buffer so wiping `baseNonce`
        // never leaves trailing HMAC bytes in a backing slice.
        return Data(output.prefix(length))
    }

    /// The X-Wing entry of the HPKE post-quantum test vectors
    /// (draft-ietf-hpke-pq, KEM 0x647a with HKDF-SHA256). Its AEAD is
    /// ChaCha20-Poly1305 (3), whose key and nonce lengths are AES-256-GCM's:
    /// the schedule differs only in the identifier it mixes in.
    static func passesKnownAnswerTest() -> Bool {
        func bytes(_ hex: String) -> Data {
            var data = Data()
            var index = hex.startIndex
            while index < hex.endIndex {
                let next = hex.index(index, offsetBy: 2)
                data.append(UInt8(hex[index..<next], radix: 16) ?? 0)
                index = next
            }
            return data
        }
        let keys = HPKEKeys(
            sharedSecret: bytes("b90cf181d95351d1091569487caaf6c3434eeb181a2c4c04631980ce139afa67"),
            info: bytes("34663634363532303666366532303631323034373732363536333639363136653230353537323665"),
            aeadID: 0x0003)
        return keys.key == bytes("4a4c042267e8ec360c83b2baf0d5e3dcca73a86531cdf67ec41d95bccfe12387")
            && keys.baseNonce == bytes("5ddfaaee10a4dfd0d8e1b49f")
    }
}
#endif

import CryptoKit
import Foundation
import LocalAuthentication
import Security

// With Swift Package Manager the C code is a target of its own. With CocoaPods
// it is part of this module, and its header comes through the umbrella header.
#if canImport(biometric_signature_xwing)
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
// - At rest it is a keychain item behind the access control a Secure Enclave
//   key would get, so it is released only after the user authenticated.
//   Nothing that protects it is public-key cryptography: wrapping it with the
//   Secure Enclave's P-256 key, as the RSA keys are, would put the algorithm
//   X-Wing is meant to outlast in front of it.
// - To decrypt, the seed is read (that is where the prompt appears), used in
//   this process, then cleared. That window is what a Secure Enclave key
//   doesn't have.
//
// The public key is a separate keychain item without access control, so
// describing a key never touches the seed.
//
// Two engines do the arithmetic. From iOS 26 / macOS 26, CryptoKit has X-Wing
// and the HPKE suite. Before that, and in apps built with an older Xcode, the
// plugin's C core does (mlkem-native and TweetNaCl's X25519, see
// `biometric_signature_xwing`), with HPKE's key schedule on top in Swift. A
// seed means the same to both, so a key survives an OS update unchanged.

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
        // The C core is checked whichever engine is used: on iOS 26 it is
        // what a key is compared against when it is created.
        guard coreSelfTest() else { return nil }
        #if DEBUG
        if forceCore {
            NSLog("biometric_signature: X-Wing uses the C core (BSIG_XWING_FORCE_CORE)")
        }
        #endif
        #if compiler(>=6.2)
        if #available(iOS 26.0, macOS 26.0, *), !forceCore {
            return cryptoKitAgreesWithCore() ? .cryptoKit : nil
        }
        #endif
        return .core
    }()

    /// Whether X-Wing keys can be created and used here.
    static var isAvailable: Bool { kind != nil }

    #if DEBUG
    /// Lets a test run the C core on an OS whose CryptoKit has X-Wing, by
    /// starting the app with `BSIG_XWING_FORCE_CORE=1` in its environment.
    /// Debug builds only.
    private static let forceCore =
        ProcessInfo.processInfo.environment["BSIG_XWING_FORCE_CORE"] == "1"

    /// Which engine is in use, for tests to assert on.
    static var engineName: String {
        switch kind {
        case .cryptoKit: return "CryptoKit"
        case .core: return "core"
        case nil: return "none"
        }
    }
    #else
    private static let forceCore = false
    #endif

    /// Fresh random bytes from the system. Throws instead of ever returning
    /// anything less: a predictable seed is a public private key.
    private static func randomBytes(_ count: Int) throws -> Data {
        var bytes = Data(count: count)
        let status = bytes.withUnsafeMutableBytes { buffer in
            SecRandomCopyBytes(kSecRandomDefault, count, buffer.baseAddress!)
        }
        guard status == errSecSuccess else {
            throw XWingError.randomnessUnavailable(status)
        }
        return bytes
    }

    /// A new seed. The caller clears it.
    static func generateSeed() throws -> Data {
        try randomBytes(XWingFormat.seedLength)
    }

    /// The raw public key of the key pair `seed` expands to.
    ///
    /// Where CryptoKit is the engine, the C core derives the key as well and
    /// the two must agree: a key is only ever created if both engines would
    /// open what is sealed to it, whichever of them a later OS or build uses.
    static func publicKey(seed: Data) throws -> Data {
        guard let kind else { throw XWingError.engine("unavailable") }
        let fromCore = try corePublicKey(seed: seed)
        if kind == .cryptoKit {
            #if compiler(>=6.2)
            if #available(iOS 26.0, macOS 26.0, *) {
                guard try cryptoKitPublicKey(seed: seed) == fromCore else {
                    throw XWingError.engine("the engines derive different public keys")
                }
            }
            #endif
        }
        return fromCore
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
        if kind == .cryptoKit {
            #if compiler(>=6.2)
            if #available(iOS 26.0, macOS 26.0, *) {
                if let plaintext = try cryptoKitOpen(
                    seed: seed, expectedPublicKey: expectedPublicKey, payload: payload, info: info) {
                    return plaintext
                }
                // CryptoKit wouldn't take the key at all. The core has the
                // last word on whether seed and public key belong together.
            }
            #endif
        }
        return try coreOpen(seed: seed, expectedPublicKey: expectedPublicKey, payload: payload, info: info)
    }

    // MARK: CryptoKit

    #if compiler(>=6.2)
    @available(iOS 26.0, macOS 26.0, *)
    private static func cryptoKitPublicKey(seed: Data) throws -> Data {
        try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: nil)
            .publicKey.rawRepresentation
    }

    /// The plaintext, or nil if CryptoKit doesn't accept the seed and public
    /// key as a pair.
    @available(iOS 26.0, macOS 26.0, *)
    private static func cryptoKitOpen(seed: Data, expectedPublicKey: Data, payload: Data, info: Data) throws -> Data? {
        guard let publicKey = try? XWingMLKEM768X25519.PublicKey(rawRepresentation: expectedPublicKey),
              let key = try? XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: publicKey),
              key.publicKey.rawRepresentation == expectedPublicKey
        else { return nil }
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

    /// Whether CryptoKit and the C core are the same X-Wing and the same HPKE
    /// on this device: they derive one public key from a seed, and both open
    /// what CryptoKit seals to it.
    @available(iOS 26.0, macOS 26.0, *)
    private static func cryptoKitAgreesWithCore() -> Bool {
        // Test data, not a secret.
        let seed = Data((0..<UInt8(XWingFormat.seedLength)).map { $0 &* 7 &+ 3 })
        let info = Data("biometric_signature/self-test".utf8)
        let message = Data([0x00, 0xff, 0x58, 0x2d, 0x57, 0x69, 0x6e, 0x67])
        do {
            let publicKey = try cryptoKitPublicKey(seed: seed)
            guard try corePublicKey(seed: seed) == publicKey else { return false }
            var sender = try HPKE.Sender(
                recipientKey: try XWingMLKEM768X25519.PublicKey(rawRepresentation: publicKey),
                ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256,
                info: info)
            let ciphertext = try sender.seal(message)
            let payload = sender.encapsulatedKey + ciphertext
            guard try cryptoKitOpen(seed: seed, expectedPublicKey: publicKey, payload: payload, info: info) == message,
                  try coreOpen(seed: seed, expectedPublicKey: publicKey, payload: payload, info: info) == message
            else { return false }
            // And neither opens it for another purpose.
            let otherInfo = Data("biometric_signature/other".utf8)
            if (try? cryptoKitOpen(seed: seed, expectedPublicKey: publicKey, payload: payload, info: otherInfo)) != nil {
                return false
            }
            if (try? coreOpen(seed: seed, expectedPublicKey: publicKey, payload: payload, info: otherInfo)) != nil {
                return false
            }
            return true
        } catch {
            return false
        }
    }
    #endif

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
        defer { sharedSecret.resetBytes(in: 0..<sharedSecret.count) }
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
}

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
        defer { secret.resetBytes(in: 0..<secret.count) }
        key = labeledExpand(prk: secret, label: "key", context: context, length: Self.keyLength)
        baseNonce = labeledExpand(prk: secret, label: "base_nonce", context: context, length: Self.nonceLength)
    }

    mutating func wipe() {
        key.resetBytes(in: 0..<key.count)
        baseNonce.resetBytes(in: 0..<baseNonce.count)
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
        var counter: UInt8 = 1
        while output.count < length {
            block = hmac(key: prk, data: block + info + Data([counter]))
            output.append(block)
            counter += 1
        }
        return output.prefix(length)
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

/// Keychain storage for the seeds of X-Wing keys: one generic password per
/// alias in the data protection keychain, which is the keychain that enforces
/// access control (the only one on iOS; on macOS the one that needs the
/// `keychain-access-groups` entitlement the plugin's Secure Enclave keys need
/// as well).
enum XWingSeedStore {
    /// How a seed is protected at rest.
    enum Protection {
        /// The item is released only after the authentication the access
        /// control describes.
        case accessControl(SecAccessControl)
        /// No authentication: for keys created with `requireAuthentication:
        /// false`, which any code in the app can then use, and read.
        case accessible(CFString)
    }

#if os(macOS)
    // The macOS keychain isn't partitioned per app the way the iOS one is.
    private static var service: String {
        "\(Bundle.main.bundleIdentifier ?? "com.visionflutter.biometric_signature").xwing_seed"
    }
#else
    private static let service = "com.visionflutter.biometric_signature.xwing_seed"
#endif

    private static let defaultAccount = "default"
    private static let namedAccountPrefix = "alias:"

    /// As in `XWingKeyStore`: the default alias and an alias called "default"
    /// get different accounts.
    private static func account(_ keyAlias: String?) -> String {
        keyAlias.map { namedAccountPrefix + $0 } ?? defaultAccount
    }

    private static func query(account: String?) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecUseDataProtectionKeychain as String: true
        ]
        if let account {
            query[kSecAttrAccount as String] = account
        }
        return query
    }

    /// Stores `seed` for `keyAlias`, replacing any seed already there. Never
    /// prompts: adding an item doesn't need the authentication reading it
    /// does.
    static func save(_ seed: Data, keyAlias: String?, protection: Protection) -> OSStatus {
        delete(keyAlias)
        var add = query(account: account(keyAlias))
        add[kSecValueData as String] = seed
        // One or the other: an access control carries its own accessibility.
        switch protection {
        case .accessControl(let accessControl):
            add[kSecAttrAccessControl as String] = accessControl
        case .accessible(let accessible):
            add[kSecAttrAccessible as String] = accessible
        }
        return SecItemAdd(add as CFDictionary, nil)
    }

    /// Reads the seed for `keyAlias`. If the item has an access control, this
    /// is where the user is asked to authenticate, with `context`'s
    /// `localizedReason` as the prompt, and the call blocks until they have:
    /// keep it off the main thread. The caller clears the seed.
    static func load(_ keyAlias: String?, context: LAContext) -> (seed: Data?, status: OSStatus) {
        var read = query(account: account(keyAlias))
        read[kSecReturnData as String] = true
        read[kSecMatchLimit as String] = kSecMatchLimitOne
        read[kSecUseAuthenticationContext as String] = context
        var out: CFTypeRef?
        let status = SecItemCopyMatching(read as CFDictionary, &out)
        guard status == errSecSuccess, let seed = out as? Data,
              seed.count == XWingFormat.seedLength else {
            return (nil, status == errSecSuccess ? errSecDecode : status)
        }
        return (seed, status)
    }

    /// Whether a seed is stored for `keyAlias`. Reads the item's attributes
    /// only, never the seed, and never prompts: an item that would need the
    /// user counts as present.
    static func exists(_ keyAlias: String?) -> Bool {
        let context = LAContext()
        context.interactionNotAllowed = true
        var probe = query(account: account(keyAlias))
        probe[kSecReturnAttributes as String] = true
        probe[kSecMatchLimit as String] = kSecMatchLimitOne
        probe[kSecUseAuthenticationContext as String] = context
        var out: CFTypeRef?
        let status = SecItemCopyMatching(probe as CFDictionary, &out)
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    @discardableResult
    static func delete(_ keyAlias: String?) -> Bool {
        let status = SecItemDelete(query(account: account(keyAlias)) as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }

    /// Deletes the seeds of every alias.
    @discardableResult
    static func deleteAll() -> Bool {
        let status = SecItemDelete(query(account: nil) as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }

    private static let usableLock = NSLock()
    private static var usable: Bool?

    /// Whether this app can use the data protection keychain at all. Always
    /// true on iOS. A macOS app without the keychain entitlement can't, and
    /// then a seed couldn't be stored, so an X-Wing key mustn't be offered.
    ///
    /// Looks for an item that doesn't exist: "not found" means the keychain
    /// answered. Nothing is created, and the answer is cached per process.
    static var isUsable: Bool {
        usableLock.lock()
        defer { usableLock.unlock() }
        if let usable { return usable }
        var probe = query(account: "availability-probe")
        probe[kSecMatchLimit as String] = kSecMatchLimitOne
        let status = SecItemCopyMatching(probe as CFDictionary, nil)
        let answer = status == errSecItemNotFound || status == errSecSuccess
        usable = answer
        return answer
    }
}

/// Keychain storage for the public halves of X-Wing keys: one generic
/// password per alias, readable without authentication, so describing a key
/// never prompts. Whether an alias has an X-Wing key is whether it has a
/// record here.
enum XWingKeyStore {
#if os(macOS)
    // The macOS keychain isn't partitioned per app the way the iOS one is.
    private static var service: String {
        "\(Bundle.main.bundleIdentifier ?? "com.visionflutter.biometric_signature").xwing_key"
    }
#else
    private static let service = "com.visionflutter.biometric_signature.xwing_key"
#endif

    private static let defaultAccount = "default"
    private static let namedAccountPrefix = "alias:"

    private static func account(_ keyAlias: String?) -> String {
        keyAlias.map { namedAccountPrefix + $0 } ?? defaultAccount
    }

    private static func query(_ keyAlias: String?) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account(keyAlias)
        ]
    }

    /// Stores the raw public key for `keyAlias`, replacing any already there.
    @discardableResult
    static func save(_ rawPublicKey: Data, keyAlias: String?, accessible: CFString) -> Bool {
        delete(keyAlias)
        var add = query(keyAlias)
        add[kSecValueData as String] = rawPublicKey
        add[kSecAttrAccessible as String] = accessible
        return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
    }

    /// The raw public key of `keyAlias`'s X-Wing key, or nil if it has none.
    static func load(_ keyAlias: String?) -> Data? {
        var q = query(keyAlias)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess,
              let data = out as? Data, data.count == XWingFormat.publicKeyLength else { return nil }
        return data
    }

    static func exists(_ keyAlias: String?) -> Bool {
        load(keyAlias) != nil
    }

    @discardableResult
    static func delete(_ keyAlias: String?) -> Bool {
        let status = SecItemDelete(query(keyAlias) as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }

    /// Deletes the records of every alias.
    @discardableResult
    static func deleteAll() -> Bool {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service
        ]
        let status = SecItemDelete(q as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }
}

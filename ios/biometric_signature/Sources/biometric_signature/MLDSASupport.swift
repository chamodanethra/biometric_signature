import CryptoKit
import Foundation
import LocalAuthentication
import Security

// ML-DSA (FIPS 204) signing keys in the Secure Enclave, available from
// iOS 26 / macOS 26 through CryptoKit.
//
// Unlike the P-256 `SecKey` the rest of the plugin uses, a CryptoKit Secure
// Enclave key is not a keychain item. Creating one returns an opaque blob that
// only this device's Secure Enclave can turn back into the key, and keeping
// that blob is up to the app. `MLDSAKeyStore` keeps it, with the public key,
// in the keychain.

/// The ML-DSA parameter sets the Secure Enclave generates.
enum MLDSAParameterSet: String, Codable {
    case mlDsa65 = "ML-DSA-65"
    case mlDsa87 = "ML-DSA-87"

    /// The length of the raw public key in bytes.
    var publicKeyLength: Int {
        switch self {
        case .mlDsa65: return 1952
        case .mlDsa87: return 2592
        }
    }

    /// The public key size in bits, reported as the key size.
    var keySizeInBits: Int { publicKeyLength * 8 }

    /// The DER AlgorithmIdentifier: the OID `2.16.840.1.101.3.4.3.18`
    /// (ML-DSA-65) or `.19` (ML-DSA-87), with no parameters.
    private var algorithmIdentifier: [UInt8] {
        let last: UInt8 = self == .mlDsa65 ? 0x12 : 0x13
        return [0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, last]
    }

    /// Wraps a raw public key in an X.509 SubjectPublicKeyInfo, the encoding
    /// the plugin reports public keys in on every platform.
    func subjectPublicKeyInfo(rawPublicKey: Data) -> Data {
        let bitString = Self.der(tag: 0x03, content: Data([0x00]) + rawPublicKey)
        return Self.der(tag: 0x30, content: Data(algorithmIdentifier) + bitString)
    }

    private static func der(tag: UInt8, content: Data) -> Data {
        var encoded = Data([tag])
        let length = content.count
        if length < 0x80 {
            encoded.append(UInt8(length))
        } else if length < 0x100 {
            encoded.append(contentsOf: [0x81, UInt8(length)])
        } else {
            encoded.append(contentsOf: [0x82, UInt8(length >> 8), UInt8(length & 0xff)])
        }
        return encoded + content
    }
}

/// An ML-DSA key as the plugin stores it. Nothing here is secret: `keyBlob`
/// is the private key wrapped by this device's Secure Enclave, which enforces
/// the key's access control whenever the blob is used.
struct MLDSAKeyRecord: Codable {
    let parameterSet: MLDSAParameterSet
    let keyBlob: Data
    let publicKey: Data

    var subjectPublicKeyInfo: Data {
        parameterSet.subjectPublicKeyInfo(rawPublicKey: publicKey)
    }
}

/// Keychain storage for `MLDSAKeyRecord`s: one generic password per alias,
/// all under one service, so the aliases can be listed without reading (or
/// prompting for) any key.
enum MLDSAKeyStore {
#if os(macOS)
    // The macOS keychain isn't partitioned per app the way the iOS one is.
    private static var service: String {
        "\(Bundle.main.bundleIdentifier ?? "com.visionflutter.biometric_signature").mldsa_key"
    }
#else
    private static let service = "com.visionflutter.biometric_signature.mldsa_key"
#endif

    private static let defaultAccount = "default"
    private static let namedAccountPrefix = "alias:"

    /// The default alias and an alias that happens to be called "default" get
    /// different accounts.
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

    /// Stores `record` for `keyAlias`, replacing any record already there.
    @discardableResult
    static func save(_ record: MLDSAKeyRecord, keyAlias: String?, accessible: CFString) -> Bool {
        guard let data = try? PropertyListEncoder().encode(record) else { return false }
        delete(keyAlias)
        var add = query(keyAlias)
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = accessible
        return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
    }

    static func load(_ keyAlias: String?) -> MLDSAKeyRecord? {
        var q = query(keyAlias)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess,
              let data = out as? Data else { return nil }
        return try? PropertyListDecoder().decode(MLDSAKeyRecord.self, from: data)
    }

    static func exists(_ keyAlias: String?) -> Bool {
        var q = query(keyAlias)
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        return SecItemCopyMatching(q as CFDictionary, nil) == errSecSuccess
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

    /// The aliases that have a record: `nil` for the default alias.
    static func aliases() -> [String?] {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll
        ]
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess,
              let items = out as? [[String: Any]] else { return [] }
        return items.compactMap { item -> String?? in
            guard let account = item[kSecAttrAccount as String] as? String else { return nil }
            if account == defaultAccount { return .some(nil) }
            guard account.hasPrefix(namedAccountPrefix) else { return nil }
            return .some(String(account.dropFirst(namedAccountPrefix.count)))
        }
    }
}

/// Thrown when this build, OS version or device has no Secure Enclave ML-DSA.
struct MLDSAUnavailableError: Error, CustomStringConvertible {
    var description: String { "ML-DSA keys need iOS 26 or macOS 26 and a Secure Enclave that supports them" }
}

/// Secure Enclave ML-DSA operations.
///
/// CryptoKit's ML-DSA types only exist in the iOS 26 / macOS 26 SDKs, which
/// ship with Swift 6.2. The `#if compiler` checks keep the plugin building
/// with older Xcode versions, where every operation reports ML-DSA as
/// unavailable; the `#available` checks do the same at run time on older OS
/// versions.
enum MLDSAEngine {
    /// Generates a key the Secure Enclave will only use as `accessControl`
    /// allows. Never prompts. Returns the wrapped key and the raw public key.
    static func generate(
        _ parameterSet: MLDSAParameterSet,
        accessControl: SecAccessControl
    ) throws -> (keyBlob: Data, publicKey: Data) {
#if compiler(>=6.2)
        if #available(iOS 26.0, macOS 26.0, *) {
            switch parameterSet {
            case .mlDsa65:
                let key = try SecureEnclave.MLDSA65.PrivateKey(accessControl: accessControl)
                return (key.dataRepresentation, key.publicKey.rawRepresentation)
            case .mlDsa87:
                let key = try SecureEnclave.MLDSA87.PrivateKey(accessControl: accessControl)
                return (key.dataRepresentation, key.publicKey.rawRepresentation)
            }
        }
#endif
        throw MLDSAUnavailableError()
    }

    /// Signs `message` with the pure ML-DSA variant and an empty context
    /// string, as Android's keystore does. If the key's access control asks
    /// for it, the Secure Enclave authenticates the user through `context`
    /// first, showing its `localizedReason`.
    static func sign(
        _ parameterSet: MLDSAParameterSet,
        keyBlob: Data,
        message: Data,
        context: LAContext
    ) throws -> Data {
#if compiler(>=6.2)
        if #available(iOS 26.0, macOS 26.0, *) {
            switch parameterSet {
            case .mlDsa65:
                return try SecureEnclave.MLDSA65
                    .PrivateKey(dataRepresentation: keyBlob, authenticationContext: context)
                    .signature(for: message)
            case .mlDsa87:
                return try SecureEnclave.MLDSA87
                    .PrivateKey(dataRepresentation: keyBlob, authenticationContext: context)
                    .signature(for: message)
            }
        }
#endif
        throw MLDSAUnavailableError()
    }

    private static let probeLock = NSLock()
    private static var probed: [MLDSAParameterSet: Bool] = [:]

    /// Whether this device's Secure Enclave generates `parameterSet` keys.
    ///
    /// The OS version alone doesn't say whether the hardware can, so the
    /// first call for each parameter set generates a key and throws it away.
    /// That stores nothing (the key only ever exists as the blob discarded
    /// here) and the answer is cached for the life of the process.
    static func isAvailable(_ parameterSet: MLDSAParameterSet) -> Bool {
        probeLock.lock()
        defer { probeLock.unlock() }
        if let known = probed[parameterSet] { return known }
        let available = probe(parameterSet)
        probed[parameterSet] = available
        return available
    }

    private static func probe(_ parameterSet: MLDSAParameterSet) -> Bool {
        guard SecureEnclave.isAvailable,
              let noAuthentication = SecAccessControlCreateWithFlags(
                  kCFAllocatorDefault,
                  kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                  [.privateKeyUsage],
                  nil
              ) else { return false }
        return (try? generate(parameterSet, accessControl: noAuthentication)) != nil
    }
}

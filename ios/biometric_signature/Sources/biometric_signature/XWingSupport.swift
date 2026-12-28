import CryptoKit
import Foundation
import LocalAuthentication
import Security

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

    /// Stores a seed for a previously cleared alias. Never
    /// prompts: adding an item doesn't need the authentication reading it
    /// does.
    static func save(_ seed: Data, keyAlias: String?, protection: Protection) -> OSStatus {
        var add = query(account: account(keyAlias))
        add[kSecValueData as String] = seed
        add[kSecAttrSynchronizable as String] = kCFBooleanFalse
        // One or the other: an access control carries its own accessibility.
        switch protection {
        case .accessControl(let accessControl):
            add[kSecAttrAccessControl as String] = accessControl
        case .accessible(let accessible):
            add[kSecAttrAccessible as String] = accessible
        }
        return SecItemAdd(add as CFDictionary, nil)
    }

    /// A successful Keychain read performs the access-control check. Keep
    /// the returned Data scoped to the operation and clear it on every exit.
    /// This is best effort: the framework can also hold internal copies.
    static func withSeed<Value>(
        _ keyAlias: String?, context: LAContext, operation: (Data) throws -> Value
    ) throws -> Value {
        var read = query(account: account(keyAlias))
        read[kSecUseAuthenticationContext as String] = context
        guard let rawSeed = try AppleKeychain.data(read) else {
            throw AppleKeychain.Failure(status: errSecItemNotFound)
        }
        var seed = SecureMemory.ownedCopy(of: rawSeed)
        defer { SecureMemory.zero(&seed) }
        guard seed.count == XWingFormat.seedLength else { throw XWingError.keyMismatch }
        return try operation(seed)
    }

    /// Whether a seed is stored for `keyAlias`. Reads the item's attributes
    /// only, never the seed, and never prompts: an item that would need the
    /// user counts as present.
    static func exists(_ keyAlias: String?) throws -> Bool {
        try AppleKeychain.contains(query(account: account(keyAlias)))
    }

    static func delete(_ keyAlias: String?) -> Bool {
        AppleKeychain.remove(query(account: account(keyAlias)))
    }

    /// Also removes a seed that `aliases` can't list: one that needs the user
    /// and was left behind when a failed creation was only partly undone. The
    /// data protection keychain deletes every match.
    static func deleteAll() -> Bool {
        AppleKeychain.remove(query(account: nil))
    }

    static func aliases() throws -> [String?] {
        try AppleKeychain.aliases(query(account: nil))
    }

    /// A Mac without the entitlement cannot have created seeds here. Do
    /// not conflate a temporary Keychain error with a missing entitlement.
    static var hasEntitlement: Bool {
        #if os(macOS)
        let probe = query(account: "availability-probe")
        return SecItemCopyMatching(probe as CFDictionary, nil) != errSecMissingEntitlement
        #else
        return true
        #endif
    }

    static var isUsable: Bool {
        let probe = query(account: "availability-probe")
        let status = SecItemCopyMatching(probe as CFDictionary, nil)
        return status == errSecItemNotFound || status == errSecSuccess
    }
}

/// Public halves remain in the original keychain so existing installations
/// and a Mac that temporarily lacks the DP entitlement can identify them.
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

    struct Record {
        let publicKey: Data
        let binding: Data?
    }

    /// Retain the dev builds' raw public key format. A separate attribute
    /// distinguishes new records from the unbound legacy ones even when
    /// their independent binding has been lost.
    static func save(_ rawPublicKey: Data, binding: Data, keyAlias: String?) throws {
        var add = query(keyAlias)
        add[kSecValueData as String] = rawPublicKey
        add[kSecAttrGeneric as String] = binding
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        add[kSecAttrSynchronizable as String] = kCFBooleanFalse
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw AppleKeychain.Failure(status: status) }
    }

    static func load(_ keyAlias: String?) throws -> Record? {
        var read = query(keyAlias)
        read[kSecReturnData as String] = true
        read[kSecReturnAttributes as String] = true
        read[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let status = SecItemCopyMatching(read as CFDictionary, &out)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw AppleKeychain.Failure(status: status) }
        guard let record = out as? [String: Any],
              let key = record[kSecValueData as String] as? Data,
              key.count == XWingFormat.publicKeyLength else {
            throw AppleKeychain.Failure(status: errSecDecode)
        }
        return Record(publicKey: key, binding: record[kSecAttrGeneric as String] as? Data)
    }

    static func delete(_ keyAlias: String?) -> Bool {
        AppleKeychain.remove(query(keyAlias))
    }

    static func aliases() throws -> [String?] {
        try AppleKeychain.aliases(AppleKeychain.password(service: service))
    }
}

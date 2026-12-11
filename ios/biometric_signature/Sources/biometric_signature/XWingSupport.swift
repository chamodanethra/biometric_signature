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

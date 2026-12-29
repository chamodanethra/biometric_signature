import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// A process may register the plugin with several Flutter engines. Keep a
/// single ordered queue across them. Serializing only the start of each
/// request would still allow an alias to change during a biometric prompt.
enum AppleKeyOperations {
    private static let queue = DispatchQueue(label: "biometric_signature.keys", qos: .userInitiated)
    private static var pending: [() -> Void] = []

    static func submit<Value>(
        _ completion: @escaping (Result<Value, Error>) -> Void,
        _ operation: @escaping (@escaping (Result<Value, Error>) -> Void) -> Void
    ) {
        queue.async {
            pending.append {
                operation { result in
                    DispatchQueue.main.async { completion(result) }
                    queue.async {
                        pending.removeFirst()
                        pending.first?()
                    }
                }
            }
            if pending.count == 1 { pending.first?() }
        }
    }
}

/// Keychain operations that must distinguish a missing item from a failed
/// read. Never load private data to inventory or verify deletion.
enum AppleKeychain {
    typealias CopyMatching = (CFDictionary, UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus

    struct Failure: Error, CustomStringConvertible {
        let status: OSStatus
        var description: String { "Keychain error (\(status))" }
    }

    static func password(service: String, account: String? = nil) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service
        ]
        if let account { query[kSecAttrAccount as String] = account }
        return query
    }

    /// Only an existence probe can count a protected item as present.
    /// A failed data or reference read must never look like a missing key.
    static func found(_ status: OSStatus, probing: Bool = false) throws -> Bool {
        switch status {
        case errSecItemNotFound: return false
        case errSecSuccess: return true
        case errSecInteractionNotAllowed where probing: return true
        default: throw Failure(status: status)
        }
    }

    static func keyReference(_ query: [String: Any]) throws -> SecKey? {
        var read = query
        let context = LAContext()
        context.interactionNotAllowed = true
        read[kSecUseAuthenticationContext as String] = context
        read[kSecReturnRef as String] = true
        var result: CFTypeRef?
        guard try found(SecItemCopyMatching(read as CFDictionary, &result)) else { return nil }
        guard let result, CFGetTypeID(result) == SecKeyGetTypeID() else { throw Failure(status: errSecDecode) }
        return (result as! SecKey)
    }

    static func data(_ query: [String: Any]) throws -> Data? {
        var read = query
        read[kSecReturnData as String] = true
        read[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(read as CFDictionary, &result)
        return try dataResult(status, result)
    }

    static func dataResult(_ status: OSStatus, _ result: CFTypeRef?) throws -> Data? {
        guard try found(status) else { return nil }
        guard let data = result as? Data else { throw Failure(status: errSecDecode) }
        return data
    }

    /// The attributes of every match, without prompting. One item that needs
    /// the user fails the whole search, even though its data isn't read.
    /// `skippingProtected` leaves such items out instead: any library in the
    /// app can store them. A locked device still fails the search.
    static func attributes(
        _ query: [String: Any], skippingProtected: Bool = false,
        copyMatching: CopyMatching = SecItemCopyMatching
    ) throws -> [[String: Any]] {
        var read = query
        if skippingProtected {
            read[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUISkip
        } else {
            let context = LAContext()
            context.interactionNotAllowed = true
            read[kSecUseAuthenticationContext as String] = context
        }
        read[kSecReturnAttributes as String] = true
        read[kSecMatchLimit as String] = kSecMatchLimitAll
        var result: CFTypeRef?
        let status = copyMatching(read as CFDictionary, &result)
        guard try found(status) else { return [] }
        guard let records = result as? [[String: Any]] else { throw Failure(status: errSecDecode) }
        return records
    }

    static func contains(_ query: [String: Any]) throws -> Bool {
        var read = query
        let context = LAContext()
        context.interactionNotAllowed = true
        read[kSecUseAuthenticationContext as String] = context
        read[kSecMatchLimit as String] = kSecMatchLimitOne
        read[kSecReturnAttributes as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(read as CFDictionary, &result)
        return try found(status, probing: true)
    }

    static func delete(_ query: [String: Any]) throws {
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw Failure(status: status) }
    }

    /// For a single account or key tag only. The file-based macOS keychain
    /// may delete just the first match of an unrestricted service query.
    static func remove(_ query: [String: Any]) -> Bool {
        do {
            try delete(query)
            return try !contains(query)
        } catch {
            return false
        }
    }

    /// A surviving EC wrapper without its RSA blob looks like an independent
    /// P-256 signer. Remove the EC key first, including during rollback.
    static func removeClassicalKeys(
        ec: [String: Any], rsa: [[String: Any]],
        removeItem: ([String: Any]) -> Bool = AppleKeychain.remove
    ) -> Bool {
        removeItem(ec) && rsa.allSatisfy(removeItem)
    }

    /// Once the v2 key has been deleted its wrapper may be the only copy.
    /// Never roll back on an inconclusive read after a successful deletion.
    static func finishRsaMigration(
        deleteSource: () throws -> Void, sourceExists: () throws -> Bool, rollback: () -> Void
    ) -> Bool {
        do {
            try deleteSource()
        } catch {
            // Only discard the new copy when the original is still present.
            if (try? sourceExists()) == true { rollback() }
            return false
        }
        return (try? sourceExists()) == false
    }

    /// Leaves out items that need the user. Of the plugin's own records only
    /// an X-Wing seed can, and its signer and public record name the same alias.
    static func aliases(
        _ query: [String: Any], copyMatching: CopyMatching = SecItemCopyMatching
    ) throws -> [String?] {
        let items = try attributes(query, skippingProtected: true, copyMatching: copyMatching)
        return items.compactMap { item -> String?? in
            guard let account = item[kSecAttrAccount as String] as? String else { return nil }
            if account == "default" { return .some(nil) }
            guard account.hasPrefix("alias:") else { return nil }
            return .some(String(account.dropFirst("alias:".count)))
        }
    }
}

/// Old builds shared one metadata record between the unnamed key and a
/// key literally called "default". Resolve both owners before changing any
/// record. A failed lookup must leave the decision for a later retry.
enum LegacyMetadataOwner {
    case neither, unnamed, named, ambiguous

    init(hasSigner: (String?) throws -> Bool) throws {
        switch (try hasSigner(nil), try hasSigner("default")) {
        case (false, false): self = .neither
        case (true, false): self = .unnamed
        case (false, true): self = .named
        case (true, true): self = .ambiguous
        }
    }

    /// macOS releases through 14.0 wrote both default aliases to the same
    /// file-based service, before the bundle identifier was part of its name.
    /// Read it without prompting and keep it until the scoped write succeeds.
    func importMacDefault(
        field: String, scopedPrefix: String,
        contains: (String) throws -> Bool, read: (String) throws -> Data?,
        save: (String, Data) throws -> Void, remove: (String) throws -> Void
    ) throws {
        let original = "com.visionflutter.biometric." + field
        guard original != scopedPrefix else { return }
        let destination: String
        switch self {
        case .unnamed: destination = scopedPrefix + ":unnamed"
        case .named: destination = scopedPrefix + ":named-default"
        case .ambiguous: destination = scopedPrefix + ":ambiguous"
        case .neither: return
        }
        // An existing scoped record is authoritative. An unscoped record
        // can also belong to a different app in the user's login keychain.
        guard try !contains(destination) else { return }
        if self != .ambiguous, try contains(scopedPrefix + ":ambiguous") { return }
        let source = original + ".default"
        guard let data = try read(source) else { return }
        try save(destination, data)
        try remove(source)
    }

    /// On rollback an older release may have written the shared record
    /// again. Its value is the newer one. Keep it until the destination
    /// has been updated, so interruption or a write failure is retryable.
    func separate(move: () -> OSStatus, refresh: () throws -> Void, removeOld: () throws -> Void) throws {
        if self == .neither {
            try removeOld()
            return
        }
        let status = move()
        switch status {
        case errSecSuccess, errSecItemNotFound: return
        case errSecDuplicateItem:
            // One quarantine marker is enough. Never infer an owner here.
            if self != .ambiguous { try refresh() }
            try removeOld()
        default: throw AppleKeychain.Failure(status: status)
        }
    }
}

enum AppleKeyPolicy {
    /// A successful OAEP operation identifies this alias even if old shared
    /// default metadata is quarantined. Never modify the quarantine itself.
    static func pinOaep(hasPadding: () throws -> Bool, save: () -> Bool) -> Bool {
        do {
            return try hasPadding() || save()
        } catch {
            return false
        }
    }

    /// Missing metadata can be a legacy key. Malformed or unreadable metadata
    /// must never be interpreted as a stored "false" or as a legacy key.
    static func flag(_ data: Data?) throws -> Bool? {
        guard let data else { return nil }
        guard data.count == 1, let value = data.first, value <= 1 else {
            throw AppleKeychain.Failure(status: errSecDecode)
        }
        return value == 1
    }

    /// Validates `alias` before creating a new key. Matches the cross-platform
    /// Dart/Android/Windows contract while keeping existing legacy aliases
    /// usable for sign, decrypt, info, and delete operations.
    ///
    /// Returns `nil` when valid, or an error message describing the violation.
    static func validateNewKeyAlias(_ alias: String?) -> String? {
        guard let alias else { return nil }
        if alias.isEmpty {
            return "keyAlias must not be empty; pass nil for the default alias"
        }
        if alias.utf16.contains(0) {
            return "keyAlias must not contain NUL characters"
        }
        if alias.utf8.count > 128 {
            return "keyAlias must be at most 128 UTF-8 bytes"
        }
        // Match Dart's String.trim, including a byte-order mark.
        if alias.unicodeScalars.allSatisfy({ $0.properties.isWhitespace || $0.value == 0xFEFF }) {
            return "keyAlias must not be whitespace-only"
        }
        for scalar in alias.unicodeScalars {
            let v = scalar.value
            let isControl = v <= 0x1F || (v >= 0x7F && v <= 0x9F)
            let isBidi = v == 0x061C || v == 0x200E || v == 0x200F
                || (v >= 0x202A && v <= 0x202E)
                || (v >= 0x2066 && v <= 0x2069)
            if isControl || isBidi {
                return "keyAlias must not contain control or bidirectional override characters"
            }
            if scalar == "/" || scalar == "\\" || scalar == "." {
                return "keyAlias must not contain path separators or dots"
            }
        }
        return nil
    }

    /// Only a positive absence of all newer markers allows PKCS#1 v1.5, and
    /// callers can strictly forbid legacy fallback via `allowLegacyRsaPkcs1: false`.
    static func mayHoldPkcs1Ciphertext(
        allowLegacyRsaPkcs1: Bool = true,
        hasPadding: () throws -> Bool,
        hasCredentials: () throws -> Bool,
        ambiguous: () throws -> Bool,
        requiresAuthentication: () throws -> Bool? = { nil },
        wrappedRequiresPasscode: () throws -> Bool = { true }
    ) -> Bool {
        guard allowLegacyRsaPkcs1 else { return false }
        do {
            guard try requiresAuthentication() != false,
                  try wrappedRequiresPasscode() else {
                return false
            }
            return try !hasPadding() && !hasCredentials() && !ambiguous()
        } catch {
            return false
        }
    }
}

/// A public record is not proof that the matching seed and signer survived.
/// Both early dev builds stored exactly the raw public key. A new pair has
/// a separate, device-only record that is written before creating the signer
/// and committed only once the matching components have been read back.
enum XWingBindingStore {
    private static func query(_ alias: String?) -> [String: Any] {
        let account = alias.map { "alias:" + $0 } ?? "default"
        return queryForAccount(account)
    }

    private static func queryForAccount(_ account: String?) -> [String: Any] {
        #if os(macOS)
        let prefix = Bundle.main.bundleIdentifier ?? "com.visionflutter.biometric_signature"
        #else
        let prefix = "com.visionflutter.biometric_signature"
        #endif
        var q = AppleKeychain.password(service: prefix + ".xwing_binding", account: account)
        q[kSecUseDataProtectionKeychain as String] = true
        return q
    }

    /// One atomic add for the pending marker or for the first verified
    /// opening of an older unbound key. Never overwrite a newer marker.
    static func insert(_ alias: String?, value: Data) throws {
        var add = query(alias)
        // Keep the intent visible even when a passcode change removes the
        // protected seed. The marker contains no secret material.
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        add[kSecAttrSynchronizable as String] = kCFBooleanFalse
        add[kSecValueData as String] = value
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw AppleKeychain.Failure(status: status) }
    }

    static let pending = Data([0])

    static func binding(alias: String?, signer: Data, publicKey: Data, legacy: Bool = false) -> Data {
        // New pairs also carry the binding on the public record. A legacy
        // pair is upgraded with a single add, leaving both old items intact.
        let name = alias.map { "alias:" + $0 } ?? "default"
        var value = Data([legacy ? 2 : 1])
        value.append(contentsOf: SHA256.hash(data: Data(name.utf8)))
        value.append(contentsOf: SHA256.hash(data: signer))
        value.append(contentsOf: SHA256.hash(data: publicKey))
        return value
    }

    static func commit(_ alias: String?, value: Data) throws {
        let attrs = [kSecValueData as String: value]
        let status = SecItemUpdate(query(alias) as CFDictionary, attrs as CFDictionary)
        guard status == errSecSuccess else { throw AppleKeychain.Failure(status: status) }
    }

    static func load(_ alias: String?) throws -> Data? {
        try AppleKeychain.data(query(alias))
    }

    static func delete(_ alias: String?) -> Bool { AppleKeychain.remove(query(alias)) }

    static func aliases() throws -> [String?] {
        try AppleKeychain.aliases(queryForAccount(nil))
    }
}

/// Resolve the complete state once per operation. Keep the reads lazy so
/// ordinary aliases do not need a second lookup of the signing key.
enum XWingState: Equatable {
    case absent
    case ready(Data, upgrade: Data?)
    case incomplete
    case unavailable

    var hasRecords: Bool { self != .absent }

    static func inspect(
        alias: String?,
        readPublic: () throws -> (publicKey: Data, binding: Data?)?,
        hasEntitlement: Bool,
        readBinding: () throws -> Data?,
        hasSeed: () throws -> Bool,
        signer: () throws -> Data?
    ) -> XWingState {
        do {
            let record = try readPublic()
            guard hasEntitlement else { return record == nil ? .absent : .unavailable }
            let binding = try readBinding()
            let seed = try hasSeed()
            if record == nil && binding == nil && !seed { return .absent }
            guard let record, seed, let identity = try signer() else { return .incomplete }
            let legacy = record.binding == nil
            let expected = XWingBindingStore.binding(alias: alias, signer: identity,
                publicKey: record.publicKey, legacy: legacy)
            if legacy && binding == nil { return .ready(record.publicKey, upgrade: expected) }
            guard binding == expected, legacy || record.binding == expected else { return .incomplete }
            return .ready(record.publicKey, upgrade: nil)
        } catch let error as AppleKeychain.Failure where error.status != errSecDecode {
            return .unavailable
        } catch {
            return .incomplete
        }
    }
}

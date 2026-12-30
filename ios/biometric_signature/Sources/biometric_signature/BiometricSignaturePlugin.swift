#if os(macOS)
import FlutterMacOS
import Cocoa
#else
import Flutter
import UIKit
#endif
import CryptoKit
import LocalAuthentication
import Security

private enum Constants {
#if os(macOS)
    static var appPrefix: String { Bundle.main.bundleIdentifier ?? "com.visionflutter.biometric_signature" }

    static func biometricKeyAlias(_ userAlias: String?) -> String {
        if let userAlias = userAlias {
            return "\(appPrefix).biometric_key_\(userAlias)"
        }
        return "\(appPrefix).biometric_key"
    }

    static func ecKeyAlias(_ userAlias: String?) -> Data {
        if let userAlias = userAlias {
            return "\(appPrefix).eckey_\(userAlias)".data(using: .utf8)!
        }
        return "\(appPrefix).eckey".data(using: .utf8)!
    }

    static func invalidationSettingKey(_ userAlias: String?) -> String {
        if let userAlias = userAlias {
            return "\(appPrefix).invalidation_setting_\(userAlias)"
        }
        return "\(appPrefix).invalidation_setting"
    }

    static let biometricKeyPrefix = "\(appPrefix).biometric_key"
    static let ecKeyPrefix = "\(appPrefix).eckey"
    static let invalidationSettingPrefix = "\(appPrefix).invalidation_setting"
#else
    static func biometricKeyAlias(_ userAlias: String?) -> String {
        if let userAlias = userAlias {
            return "biometric_key_\(userAlias)"
        }
        return "biometric_key"
    }

    static func ecKeyAlias(_ userAlias: String?) -> Data {
        if let userAlias = userAlias {
            return "com.visionflutter.eckey_\(userAlias)".data(using: .utf8)!
        }
        return "com.visionflutter.eckey".data(using: .utf8)!
    }

    static func invalidationSettingKey(_ userAlias: String?) -> String {
        if let userAlias = userAlias {
            return "com.visionflutter.biometric_signature.invalidation_setting_\(userAlias)"
        }
        return "com.visionflutter.biometric_signature.invalidation_setting"
    }

    static let biometricKeyPrefix = "biometric_key"
    static let ecKeyPrefix = "com.visionflutter.eckey"
    static let invalidationSettingPrefix = "com.visionflutter.biometric_signature.invalidation_setting"
#endif

    static var useDataProtectionOnMac: Bool {
#if os(macOS)
        return XWingSeedStore.hasEntitlement
#else
        return false
#endif
    }
}

// MARK: - Domain State (biometry change detection)
enum DomainState {
#if os(macOS)
    static var service: String { "\(Constants.appPrefix).domain_state" }
    private static let legacyUnscopedService = "com.visionflutter.biometric_signature.domain_state"
#else
    static let service = "com.visionflutter.biometric_signature.domain_state"
#endif

    private static func account(_ userAlias: String?) -> String {
        if let userAlias = userAlias {
            return "biometric_domain_state_v1_\(userAlias)"
        }
        return "biometric_domain_state_v1"
    }

    private static func query(_ userAlias: String?, service: String = Self.service, dataProtection: Bool) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account(userAlias)
        ]
        if dataProtection {
            q[kSecUseDataProtectionKeychain as String] = true
        }
        return q
    }

    /// The enrolled biometrics right now, or why they can't be read, such as a
    /// lockout. Only enrollment-bound keys need this: without a snapshot we
    /// cannot report a subsequent change in enrollment.
    static func current(context: LAContext = LAContext()) -> Result<Data, NSError> {
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error),
              let state = context.evaluatedPolicyDomainState else {
            return .failure(error ?? NSError(domain: LAErrorDomain, code: Int(kLAErrorBiometryNotAvailable)))
        }
        return .success(state)
    }

    static func save(_ state: Data?, for userAlias: String?) -> Bool {
        guard let state = state else { return false }

        let base = query(userAlias, dataProtection: Constants.useDataProtectionOnMac)
        let attrs: [String: Any] = [
            kSecValueData as String: state,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        let status = SecItemUpdate(base as CFDictionary, attrs as CFDictionary)
        let writeSuccess: Bool
        if status == errSecItemNotFound {
            var add = base
            add[kSecValueData as String] = state
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            add[kSecAttrSynchronizable as String] = kCFBooleanFalse
            writeSuccess = SecItemAdd(add as CFDictionary, nil) == errSecSuccess
        } else {
            writeSuccess = status == errSecSuccess
        }
        if writeSuccess && Constants.useDataProtectionOnMac {
            _ = AppleKeychain.remove(query(userAlias, dataProtection: false))
        }
        return writeSuccess
    }

    static func loadSaved(_ userAlias: String?) -> Data? {
        func read(service: String, dataProtection: Bool) -> Data? {
            var q = query(userAlias, service: service, dataProtection: dataProtection)
            let context = LAContext()
            context.interactionNotAllowed = true
            q[kSecUseAuthenticationContext as String] = context
            q[kSecReturnData as String] = true
            q[kSecMatchLimit as String] = kSecMatchLimitOne
            var out: CFTypeRef?
            let s = SecItemCopyMatching(q as CFDictionary, &out)
            if s == errSecSuccess, let d = out as? Data { return d }
            return nil
        }
        if Constants.useDataProtectionOnMac, let d = read(service: service, dataProtection: true) {
            return d
        }
        if let d = read(service: service, dataProtection: false) {
            return d
        }
#if os(macOS)
        return read(service: legacyUnscopedService, dataProtection: false)
#else
        return nil
#endif
    }

    @discardableResult
    static func deleteSaved(_ userAlias: String?) -> Bool {
        let dpRemoved = !Constants.useDataProtectionOnMac || AppleKeychain.remove(query(userAlias, dataProtection: true))
        let legacyRemoved = AppleKeychain.remove(query(userAlias, dataProtection: false))
        return dpRemoved && legacyRemoved
    }
}

// MARK: - Invalidation Setting Storage
private enum InvalidationSetting {
    private static func query(_ userAlias: String?, dataProtection: Bool) -> [String: Any] {
        let key = Constants.invalidationSettingKey(userAlias)
        var q = AppleKeychain.password(service: key, account: key)
        if dataProtection {
            q[kSecUseDataProtectionKeychain as String] = true
        }
        return q
    }

    @discardableResult
    static func save(_ invalidateOnEnrollment: Bool, userAlias: String?) -> Bool {
        let data = invalidateOnEnrollment ? Data([1]) : Data([0])
        let base = query(userAlias, dataProtection: Constants.useDataProtectionOnMac)
        let attrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        let status = SecItemUpdate(base as CFDictionary, attrs as CFDictionary)
        let writeSuccess: Bool
        if status == errSecItemNotFound {
            var add = base
            add[kSecValueData as String] = data
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            add[kSecAttrSynchronizable as String] = kCFBooleanFalse
            writeSuccess = SecItemAdd(add as CFDictionary, nil) == errSecSuccess
        } else {
            writeSuccess = status == errSecSuccess
        }
        if writeSuccess && Constants.useDataProtectionOnMac {
            _ = AppleKeychain.remove(query(userAlias, dataProtection: false))
        }
        return writeSuccess
    }

    static func load(_ userAlias: String?) -> Bool? {
        func read(dataProtection: Bool) -> Bool? {
            var q = query(userAlias, dataProtection: dataProtection)
            let context = LAContext()
            context.interactionNotAllowed = true
            q[kSecUseAuthenticationContext as String] = context
            q[kSecReturnData as String] = true
            q[kSecMatchLimit as String] = kSecMatchLimitOne
            var out: CFTypeRef?
            let s = SecItemCopyMatching(q as CFDictionary, &out)
            if s == errSecSuccess, let d = out as? Data, let first = d.first {
                return first == 1
            }
            return nil
        }
        if Constants.useDataProtectionOnMac, let value = read(dataProtection: true) {
            return value
        }
        return read(dataProtection: false)
    }

    @discardableResult
    static func delete(_ userAlias: String?) -> Bool {
        let dpRemoved = !Constants.useDataProtectionOnMac || AppleKeychain.remove(query(userAlias, dataProtection: true))
        let legacyRemoved = AppleKeychain.remove(query(userAlias, dataProtection: false))
        return dpRemoved && legacyRemoved
    }
}

// MARK: - Per-key settings

/// The original service name used "default" for both a nil alias and
/// a literal "default". Reserve two names outside the old dot namespace.
/// Other aliases retain their storage, including aliases with punctuation.
private enum KeyMetadata: String, CaseIterable {
    case deviceCredentials
    case requireAuthentication
    case unlockedDevice
    case rsaPublicKey
    case rsaPadding

#if os(macOS)
    var prefix: String { "\(Constants.appPrefix).biometric.\(rawValue)" }
    private var legacyUnscopedPrefix: String { "com.visionflutter.biometric." + rawValue }
#else
    var prefix: String { "com.visionflutter.biometric." + rawValue }
#endif

    private func service(_ alias: String?, prefix: String) -> String {
        guard let alias else { return prefix + ":unnamed" }
        if alias == "default" { return prefix + ":named-default" }
        return prefix + "." + alias
    }

    private func service(_ alias: String?) -> String {
        service(alias, prefix: prefix)
    }

    private func query(_ alias: String?, dataProtection: Bool) -> [String: Any] {
        query(service: service(alias), dataProtection: dataProtection)
    }

    private func query(service name: String, dataProtection: Bool) -> [String: Any] {
        var q = AppleKeychain.password(service: name, account: name)
        if dataProtection {
            q[kSecUseDataProtectionKeychain as String] = true
        }
        return q
    }

    private func quarantine(dataProtection: Bool) -> [String: Any] {
        query(service: prefix + ":ambiguous", dataProtection: dataProtection)
    }

#if os(macOS)
    private func legacyQuery(_ serviceName: String) -> [String: Any] {
        let context = LAContext()
        context.interactionNotAllowed = true
        var q = query(service: serviceName, dataProtection: false)
        q[kSecUseAuthenticationContext as String] = context
        return q
    }

    private func readLegacyUnscoped(serviceName: String) throws -> Data? {
        try AppleKeychain.data(legacyQuery(serviceName))
    }
#endif

    private func separateLegacyRecord(owner: LegacyMetadataOwner, dataProtection: Bool) throws {
        let legacy = prefix + ".default"
        var old = AppleKeychain.password(service: legacy, account: legacy)
        if dataProtection {
            old[kSecUseDataProtectionKeychain as String] = true
        }
        let quarantineQuery = quarantine(dataProtection: dataProtection)
        // An earlier upgrade may have quarantined an orphan. Once both
        // signers are gone there is no owner, even if a v2.x RSA key is
        // awaiting migration. That key never carried these records.
        if owner == .neither, try AppleKeychain.contains(quarantineQuery) {
            try AppleKeychain.delete(quarantineQuery)
        }
        guard try AppleKeychain.contains(old) else { return }
        let destination = owner == .ambiguous ? prefix + ":ambiguous" : service(owner == .named ? "default" : nil)
        try owner.separate(move: {
            let attrs: [String: Any] = [
                kSecAttrService as String: destination,
                kSecAttrAccount as String: destination,
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            ]
            return SecItemUpdate(old as CFDictionary, attrs as CFDictionary)
        }, refresh: {
            guard let current = try AppleKeychain.data(old) else { return }
            var target = AppleKeychain.password(service: destination, account: destination)
            if dataProtection {
                target[kSecUseDataProtectionKeychain as String] = true
            }
            let attrs: [String: Any] = [
                kSecValueData as String: current,
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            ]
            let status = SecItemUpdate(target as CFDictionary, attrs as CFDictionary)
            guard status == errSecSuccess else { throw AppleKeychain.Failure(status: status) }
        }, removeOld: {
            try AppleKeychain.delete(old)
        })
    }

    func separateLegacyRecord(owner: LegacyMetadataOwner) throws {
        let useDP = Constants.useDataProtectionOnMac
        if useDP {
            try separateLegacyRecord(owner: owner, dataProtection: true)
        }
        try separateLegacyRecord(owner: owner, dataProtection: false)
#if os(macOS)
        try owner.importMacDefault(field: rawValue, scopedPrefix: prefix, contains: { name in
            if useDP, try AppleKeychain.contains(query(service: name, dataProtection: true)) { return true }
            return try AppleKeychain.contains(query(service: name, dataProtection: false))
        }, read: readLegacyUnscoped, save: { name, value in
            var add = query(service: name, dataProtection: useDP)
            add[kSecValueData as String] = value
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            add[kSecAttrSynchronizable as String] = kCFBooleanFalse
            let status = SecItemAdd(add as CFDictionary, nil)
            guard status == errSecSuccess else { throw AppleKeychain.Failure(status: status) }
        }, remove: { try AppleKeychain.delete(legacyQuery($0)) })
#endif
    }

    func isAmbiguous() throws -> Bool {
        if Constants.useDataProtectionOnMac, try AppleKeychain.contains(quarantine(dataProtection: true)) {
            return true
        }
        if try AppleKeychain.contains(quarantine(dataProtection: false)) {
            return true
        }
#if os(macOS)
        return try readLegacyUnscoped(serviceName: legacyUnscopedPrefix + ":ambiguous") != nil
#else
        return false
#endif
    }

    func exists(_ alias: String?) throws -> Bool {
        if Constants.useDataProtectionOnMac, try AppleKeychain.contains(query(alias, dataProtection: true)) {
            return true
        }
        if try AppleKeychain.contains(query(alias, dataProtection: false)) {
            return true
        }
#if os(macOS)
        return try readLegacyUnscoped(serviceName: service(alias, prefix: legacyUnscopedPrefix)) != nil
#else
        return false
#endif
    }

    func read(_ alias: String?) throws -> Data? {
        if Constants.useDataProtectionOnMac, let data = try AppleKeychain.data(query(alias, dataProtection: true)) {
            return data
        }
        if let data = try AppleKeychain.data(query(alias, dataProtection: false)) {
            return data
        }
#if os(macOS)
        return try readLegacyUnscoped(serviceName: service(alias, prefix: legacyUnscopedPrefix))
#else
        return nil
#endif
    }

    @discardableResult
    func save(_ data: Data, for alias: String?) -> Bool {
        let base = query(alias, dataProtection: Constants.useDataProtectionOnMac)
        let attrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        let status = SecItemUpdate(base as CFDictionary, attrs as CFDictionary)
        let saved: Bool
        if status != errSecItemNotFound {
            saved = status == errSecSuccess
        } else {
            var add = base
            add[kSecValueData as String] = data
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            add[kSecAttrSynchronizable as String] = kCFBooleanFalse
            saved = SecItemAdd(add as CFDictionary, nil) == errSecSuccess
        }
        if saved && Constants.useDataProtectionOnMac {
            _ = AppleKeychain.remove(query(alias, dataProtection: false))
        }
        return saved
    }

    @discardableResult
    func delete(_ alias: String?) -> Bool {
        let dpRemoved = !Constants.useDataProtectionOnMac || AppleKeychain.remove(query(alias, dataProtection: true))
        let legacyRemoved = AppleKeychain.remove(query(alias, dataProtection: false))
        return dpRemoved && legacyRemoved
    }
}

private enum DeviceCredentialsSetting {
    static func save(_ keyAlias: String?, allowsDeviceCredentials: Bool) -> Bool {
        KeyMetadata.deviceCredentials.save(Data([allowsDeviceCredentials ? 1 : 0]), for: keyAlias)
    }

    static func read(_ keyAlias: String?) -> Bool? {
        try? AppleKeyPolicy.flag(KeyMetadata.deviceCredentials.read(keyAlias))
    }
}

private enum RequireAuthenticationSetting {
    @discardableResult
    static func save(_ keyAlias: String?, requiresAuthentication: Bool) -> Bool {
        KeyMetadata.requireAuthentication.save(Data([requiresAuthentication ? 1 : 0]), for: keyAlias)
    }

    static func read(_ keyAlias: String?) -> Bool? {
        try? AppleKeyPolicy.flag(KeyMetadata.requireAuthentication.read(keyAlias))
    }
}

/// The RSA private key needs authentication to unwrap. Keep a separate
/// public copy so getKeyInfo never has to perform that operation.
private enum RsaPublicKeyStore {
    @discardableResult
    static func save(_ keyAlias: String?, publicKey: SecKey) -> Bool {
        guard let data = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else { return false }
        return KeyMetadata.rsaPublicKey.save(data, for: keyAlias)
    }

    static func load(_ keyAlias: String?) throws -> SecKey? {
        guard let data = try KeyMetadata.rsaPublicKey.read(keyAlias) else { return nil }
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic
        ]
        return SecKeyCreateWithData(data as CFData, attrs as CFDictionary, nil)
    }
}

private enum RsaPaddingSetting {
    private static let oaepOnly = Data("oaep".utf8)

    static func saveOaepOnly(_ keyAlias: String?) -> Bool {
        KeyMetadata.rsaPadding.save(oaepOnly, for: keyAlias)
    }
}

public class BiometricSignaturePlugin: NSObject, FlutterPlugin, BiometricSignatureApi {

    private static let keyInvalidatedMessage =
        "The key was permanently invalidated by a biometric enrollment change. Delete it and create a new one."

    /// Shows `cancelButtonText` on the prompt `context` evaluates. A missing or
    /// empty text keeps the system's default.
    private static func applyCancelTitle(_ cancelTitle: String?, to context: LAContext) {
        if let cancelTitle, !cancelTitle.isEmpty {
            context.localizedCancelTitle = cancelTitle
        }
    }

    /// The text a prompt shows. A blank `message` counts as missing:
    /// `evaluatePolicy` raises an exception for an empty reason.
    static func promptReason(_ message: String?, default defaultReason: String = "Authenticate") -> String {
        guard let message, !message.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return defaultReason
        }
        return message
    }

    /// The context for a prompt the plugin evaluates itself. An empty fallback
    /// title hides the system's button for entering the passcode, so it is
    /// only set where the passcode isn't allowed.
    static func promptContext(buttons: PromptButtons, allowDeviceCredentials: Bool) -> LAContext {
        let context = LAContext()
        if !allowDeviceCredentials {
            context.localizedFallbackTitle = ""
        }
        buttons.apply(to: context)
        return context
    }

    struct PromptButtons {
        let cancel: String?
        let fallback: String?

        init(cancel: String?, fallback: String?, allowDeviceCredentials: Bool) {
            self.cancel = cancel
            if !allowDeviceCredentials, let fallback,
               !fallback.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                self.fallback = fallback
            } else {
                self.fallback = nil
            }
        }

        var offersFallback: Bool { fallback != nil }

        func forKey(usesDeviceCredentials: Bool?) -> PromptButtons {
            guard usesDeviceCredentials == false else {
                return PromptButtons(cancel: cancel, fallback: nil, allowDeviceCredentials: true)
            }
            return self
        }

        func apply(to context: LAContext) {
            BiometricSignaturePlugin.applyCancelTitle(cancel, to: context)
            if let fallback {
                context.localizedFallbackTitle = fallback
            }
        }

        /// Preserve cancellation for system-provided fallback buttons unless the app opted in.
        func outcome(_ code: BiometricError) -> BiometricError {
            code == .userFallback && !offersFallback ? .userCanceled : code
        }
    }

    public static func register(with registrar: FlutterPluginRegistrar) {
        let instance = BiometricSignaturePlugin()
#if os(macOS)
        BiometricSignatureApiSetup.setUp(binaryMessenger: registrar.messenger, api: instance)
#else
        BiometricSignatureApiSetup.setUp(binaryMessenger: registrar.messenger(), api: instance)
#endif
    }


    // MARK: - BiometricSignatureApi Implementation

    // `biometricStrength` is Android-only: Apple platforms only offer strong
    // biometrics (Face ID, Touch ID, Optic ID).
    func biometricAuthAvailable(biometricStrength: BiometricStrength?, completion: @escaping (Result<BiometricAvailability, Error>) -> Void) {
        let context = LAContext()
        var error: NSError?
        let canEvaluate = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)

        var availableBiometrics: [BiometricType?] = []
        if canEvaluate {
#if os(macOS)
             if #available(macOS 10.15, *) {
                 switch context.biometryType {
                 case .touchID: availableBiometrics.append(.fingerprint)
                 default: break
                 }
             }
#else
             if #available(iOS 11.0, *) {
                 switch context.biometryType {
                 case .faceID: availableBiometrics.append(.face)
                 case .touchID: availableBiometrics.append(.fingerprint)
                 default: break
                 }
             }
#endif
        }

        let hasEnrolled = error?.code != LAError.biometryNotEnrolled.rawValue

        completion(.success(BiometricAvailability(
            canAuthenticate: canEvaluate,
            hasEnrolledBiometrics: hasEnrolled,
            availableBiometrics: availableBiometrics,
            reason: error?.localizedDescription
        )))
    }

    func createKeys(
        keyAlias: String?,
        config: CreateKeysConfig?,
        keyFormat: KeyFormat,
        promptMessage: String?,
        completion: @escaping (Result<KeyCreationResult, Error>) -> Void
    ) {
        AppleKeyOperations.submit(completion) { done in
            self.runCreateKeys(keyAlias: keyAlias, config: config, keyFormat: keyFormat, promptMessage: promptMessage, completion: done)
        }
    }

    private func runCreateKeys(
        keyAlias: String?,
        config: CreateKeysConfig?,
        keyFormat: KeyFormat,
        promptMessage: String?,
        completion: @escaping (Result<KeyCreationResult, Error>) -> Void
    ) {
        if let aliasError = AppleKeyPolicy.validateNewKeyAlias(keyAlias) {
            completion(.success(KeyCreationResult(
                publicKey: nil,
                error: aliasError,
                code: .invalidInput
            )))
            return
        }
        let occupied: Bool
        do {
            if config?.failIfExists != true, !XWingSeedStore.hasEntitlement,
               try MLDSAKeyStore.hasProtectionMarker(keyAlias) {
                completion(.success(KeyCreationResult(error: "Key records temporarily unavailable", code: .notAvailable)))
                return
            }
            try separateLegacyMetadata(keyAlias)
            if config?.failIfExists == true {
                let state = xWingState(keyAlias)
                guard state != .unavailable else {
                    completion(.success(KeyCreationResult(error: "Key records temporarily unavailable", code: .notAvailable)))
                    return
                }
                occupied = try hasAnyKey(keyAlias) || state.hasRecords
            } else {
                occupied = false
            }
        } catch {
            completion(.success(KeyCreationResult(error: "Key metadata unavailable", code: .notAvailable)))
            return
        }
        if occupied {
            #if DEBUG
            let message = "A key with alias '\(keyAlias ?? "default")' already exists"
            #else
            let message = "A key with this alias already exists"
            #endif
            completion(.success(KeyCreationResult(
                publicKey: nil,
                error: message,
                code: .keyAlreadyExists
            )))
            return
        }

        // Key attestation is Android-only: Apple has no public API to attest an
        // individual Secure Enclave key. Silently ignoring the challenge would
        // hand back an unattested key the caller believes is attested, so unless
        // the attestation mode allows falling back, this fails in-band before
        // any existing key is touched.
        var attestationFallbackReason: String? = nil
        let attestationMode = config?.attestationMode ?? .enforceOnChallenge
        if let challenge = config?.attestationChallenge, attestationMode != .disabled {
            if challenge.data.isEmpty || challenge.data.count > 128 {
                completion(.success(KeyCreationResult(
                    error: "attestationChallenge must be between 1 and 128 bytes",
                    code: .invalidInput
                )))
                return
            }
            let unsupported = "Key attestation (attestationChallenge) is only supported on Android"
            if attestationMode == .enforceOnChallenge {
                completion(.success(KeyCreationResult(
                    error: unsupported,
                    code: .notSupported,
                    attestationErrorCode: .notSupported,
                    attestationError: unsupported
                )))
                return
            }
            attestationFallbackReason = unsupported
        }

        // What to create is the first of `config.keyTypes` this device
        // supports that can decrypt with one of `config.decryptionAlgorithms`,
        // if any are asked for. That is settled here, before any prompt and
        // before the existing key for the alias is deleted, so a request
        // nothing satisfies changes nothing, and no type outside the lists is
        // ever created.
        let keyTypes = config?.keyTypes ?? [.rsa2048]
        let decryptionAlgorithms = config?.decryptionAlgorithms ?? []
        let requireHardwareBacked = config?.requireHardwareBacked ?? false
        let unlockedDeviceRequired = config?.unlockedDeviceRequired ?? false
        guard !keyTypes.isEmpty else {
            completion(.success(KeyCreationResult(
                error: "keyTypes must name at least one key type",
                code: .invalidInput
            )))
            return
        }
        guard let selection = Self.selectKey(
            keyTypes: keyTypes,
            decryptionAlgorithms: decryptionAlgorithms,
            requireHardwareBacked: requireHardwareBacked
        ) else {
            completion(.success(KeyCreationResult(
                error: Self.unsupportedRequestMessage(
                    keyTypes: keyTypes,
                    decryptionAlgorithms: decryptionAlgorithms,
                    requireHardwareBacked: requireHardwareBacked
                ),
                code: .notSupported
            )))
            return
        }
        let keyType = selection.keyType
        // An X-Wing decryption key is a second key next to the signing key.
        let xWing = selection.decryptionAlgorithm == .xWing

        // Extract config values with defaults
        let useDeviceCredentials = config?.useDeviceCredentials ?? false
        let requireAuthentication = config?.requireAuthentication ?? true
        // Defaults to `true` on every platform: an unset flag produces a
        // `.biometryCurrentSet` key, matching AndroidKeyStore's own default for
        // auth-bound keys. Pass `false` explicitly for a `.biometryAny` key that
        // survives enrollment changes.
        //
        // A non-interactive key (requireAuthentication == false) carries no
        // biometry flag at all, and a device-credential key uses `.userPresence`,
        // which the passcode can always satisfy. Neither can be invalidated by an
        // enrollment change; recording either as invalidatable would make
        // `getKeyInfo(checkValidity:)` report a still-usable key as invalid.
        let biometryCurrentSet = (config?.setInvalidatedByBiometricEnrollment ?? true)
            && requireAuthentication
            && !useDeviceCredentials
        // A non-interactive key (requireAuthentication == false) must never prompt,
        // not even at creation time, regardless of enforceBiometric.
        let enforceBiometric = (config?.enforceBiometric ?? false) && requireAuthentication
        let prompt = Self.promptReason(promptMessage, default: "Authenticate to create keys")

        let authType: AuthenticationType? = enforceBiometric ? inferAuthenticationType(allowDeviceCredentials: useDeviceCredentials) : nil

        // Confirm user presence and derive the new X-Wing key before
        // retiring the old alias. A rejected prompt or engine error must
        // leave the old key intact.
        let generateBlock = {
            // An enrollment-bound key needs a snapshot of the enrolled
            // biometrics. Take it before the old key goes: it can't be read
            // during a lockout, or while Face ID is denied for the app.
            var enrollment: Data?
            if biometryCurrentSet {
                switch DomainState.current() {
                case .success(let state):
                    enrollment = state
                case .failure(let error):
                    completion(.success(KeyCreationResult(
                        error: "Could not read the biometric enrollment",
                        code: self.mapLAError(error)
                    )))
                    return
                }
            }
            var seed = Data()
            defer { SecureMemory.zero(&seed) }
            let pair: (publicKey: Data, protection: XWingSeedStore.Protection)?
            do {
                if xWing {
                    seed = try XWingEngine.generateSeed()
                    pair = try Self.prepareXWingKey(
                        seed: seed,
                        requireAuthentication: requireAuthentication,
                        useDeviceCredentials: useDeviceCredentials,
                        biometryCurrentSet: biometryCurrentSet,
                        unlockedDeviceRequired: unlockedDeviceRequired
                    )
                } else {
                    pair = nil
                }
            } catch {
                #if DEBUG
                let message = "X-Wing preparation failed: \(error)"
                #else
                let message = "X-Wing preparation failed"
                #endif
                completion(.success(KeyCreationResult(error: message, code: .unknown)))
                return
            }
            guard self.deleteExistingKeys(keyAlias) else {
                completion(.success(KeyCreationResult(error: "Could not retire the previous key", code: .notAvailable)))
                return
            }
            do {
                if xWing { try XWingBindingStore.insert(keyAlias, value: XWingBindingStore.pending) }
            } catch {
                #if DEBUG
                let message = "Could not stage the X-Wing pair: \(error)"
                #else
                let message = "Could not stage the X-Wing pair"
                #endif
                completion(.success(KeyCreationResult(error: message, code: .unknown)))
                return
            }
            self.performKeyGeneration(
                keyAlias: keyAlias,
                useDeviceCredentials: useDeviceCredentials,
                biometryCurrentSet: biometryCurrentSet,
                enrollment: enrollment,
                keyType: keyType,
                keyFormat: keyFormat,
                authenticationType: authType,
                requireAuthentication: requireAuthentication,
                unlockedDeviceRequired: unlockedDeviceRequired
            ) { result in
                guard case .success(var created) = result, created.code == .success else {
                    if self.deleteExistingKeys(keyAlias) {
                        completion(result)
                    } else {
                        completion(.success(KeyCreationResult(error: "Could not clean up the incomplete key", code: .unknown)))
                    }
                    return
                }
                if let pair {
                    do {
                        try self.commitXWingKey(keyAlias, seed: seed, publicKey: pair.publicKey,
                            protection: pair.protection, created: created, keyFormat: keyFormat)
                    } catch {
                        let removed = self.deleteExistingKeys(keyAlias)
                        let detail = removed ? "" : " (cleanup incomplete)"
                        #if DEBUG
                        let message = "X-Wing key creation failed: \(error)\(detail)"
                        #else
                        let message = "X-Wing key creation failed\(detail)"
                        #endif
                        completion(.success(KeyCreationResult(error: message, code: .unknown)))
                        return
                    }
                    created.decryptingPublicKey = self.formatSpki(
                        XWingFormat.subjectPublicKeyInfo(rawPublicKey: pair.publicKey), format: keyFormat)
                    created.decryptionAlgorithm = .xWing
                    created.isHybridMode = true
                }
                if let reason = attestationFallbackReason {
                    created.attestationErrorCode = .notSupported
                    created.attestationError = reason
                }
                completion(.success(created))
            }
        }

        if enforceBiometric {
            let buttons = PromptButtons(
                cancel: config?.cancelButtonText,
                fallback: config?.fallbackButtonText,
                allowDeviceCredentials: useDeviceCredentials
            )
            let context = Self.promptContext(buttons: buttons, allowDeviceCredentials: useDeviceCredentials)
            context.localizedReason = prompt

            let policy: LAPolicy = useDeviceCredentials ? .deviceOwnerAuthentication : .deviceOwnerAuthenticationWithBiometrics
            context.evaluatePolicy(policy, localizedReason: prompt) { success, error in
                if success {
                    // Registration snapshots the biometric state. Leave
                    // LocalAuthentication's callback queue before that query.
                    DispatchQueue.global(qos: .userInitiated).async { generateBlock() }
                } else {
                    let code = buttons.outcome(self.mapLAError(error as NSError?))
                    completion(.success(KeyCreationResult(publicKey: nil, error: "Authentication failed", code: code)))
                }
            }
        } else {
            generateBlock()
        }
    }

    func createSignature(
        payload: String,
        keyAlias: String?,
        config: CreateSignatureConfig?,
        signatureFormat: SignatureFormat,
        keyFormat: KeyFormat,
        promptMessage: String?,
        completion: @escaping (Result<SignatureResult, Error>) -> Void
    ) {
        if payload.isEmpty {
             completion(.success(SignatureResult(signature: nil, signatureBytes: nil, publicKey: nil, error: "Payload is required", code: .invalidInput)))
             return
        }
        if payload.utf8.count > Self.maxPayloadBytes {
             completion(.success(SignatureResult(signature: nil, signatureBytes: nil, publicKey: nil, error: "Payload exceeds maximum size of \(Self.maxPayloadBytes) bytes", code: .invalidInput)))
             return
        }

        guard let dataToSign = payload.data(using: .utf8) else {
             completion(.success(SignatureResult(signature: nil, signatureBytes: nil, publicKey: nil, error: "Invalid payload", code: .invalidInput)))
             return
        }

        createSignatureInternal(dataToSign: dataToSign, keyAlias: keyAlias, config: config, signatureFormat: signatureFormat, keyFormat: keyFormat, promptMessage: promptMessage, completion: completion)
    }

    func createSignatureFromBytes(
        payload: FlutterStandardTypedData,
        keyAlias: String?,
        config: CreateSignatureConfig?,
        signatureFormat: SignatureFormat,
        keyFormat: KeyFormat,
        promptMessage: String?,
        completion: @escaping (Result<SignatureResult, Error>) -> Void
    ) {
        let dataToSign = payload.data
        if dataToSign.isEmpty {
             completion(.success(SignatureResult(signature: nil, signatureBytes: nil, publicKey: nil, error: "Payload is required", code: .invalidInput)))
             return
        }
        if dataToSign.count > Self.maxPayloadBytes {
             completion(.success(SignatureResult(signature: nil, signatureBytes: nil, publicKey: nil, error: "Payload exceeds maximum size of \(Self.maxPayloadBytes) bytes", code: .invalidInput)))
             return
        }

        createSignatureInternal(dataToSign: dataToSign, keyAlias: keyAlias, config: config, signatureFormat: signatureFormat, keyFormat: keyFormat, promptMessage: promptMessage, completion: completion)
    }

    private func createSignatureInternal(
        dataToSign: Data,
        keyAlias: String?,
        config: CreateSignatureConfig?,
        signatureFormat: SignatureFormat,
        keyFormat: KeyFormat,
        promptMessage: String?,
        completion: @escaping (Result<SignatureResult, Error>) -> Void
    ) {
        AppleKeyOperations.submit(completion) { done in
            self.runCreateSignatureInternal(dataToSign: dataToSign, keyAlias: keyAlias, config: config, signatureFormat: signatureFormat, keyFormat: keyFormat, promptMessage: promptMessage, completion: done)
        }
    }

    // Run on the same AppleKeyOperations queue as the subsequent use. Do
    // not re-submit getKeyInfo to the queue or prompt to inspect a key.
    private func keyUseFailure(_ alias: String?, _ requirements: KeyUseRequirements) -> BiometricError? {
        var failure: BiometricError? = .notAvailable
        runGetKeyInfo(keyAlias: alias, checkValidity: false, keyFormat: .base64) { result in
            if case .success(let info) = result {
                failure = Self.checkStoredKey(info, requirements)
            }
        }
        return failure
    }

    static func checkStoredKey(_ info: KeyInfo, _ requirements: KeyUseRequirements) -> BiometricError? {
        guard info.exists == true else { return .keyNotFound }
        guard !requirements.authentication || info.requiresAuthentication == true,
              !requirements.hardware || info.securityLevel == .secureEnclave,
              !requirements.unlocked || info.unlockedDeviceRequired == true,
              !requirements.enrollment || (info.invalidatedByBiometricEnrollment == true &&
                                           info.allowsDeviceCredentials == false),
              !requirements.biometricOnly || info.allowsDeviceCredentials == false
        else { return .notSupported }
        return nil
    }

    private func runCreateSignatureInternal(
        dataToSign: Data,
        keyAlias: String?,
        config: CreateSignatureConfig?,
        signatureFormat: SignatureFormat,
        keyFormat: KeyFormat,
        promptMessage: String?,
        completion: @escaping (Result<SignatureResult, Error>) -> Void
    ) {
        do {
            try separateLegacyMetadata(keyAlias)
        } catch {
            completion(.success(SignatureResult(error: "Key metadata unavailable", code: .notAvailable)))
            return
        }
        if let requirements = config?.keyUseRequirements,
           let code = keyUseFailure(keyAlias, requirements) {
            completion(.success(SignatureResult(error: "Required key properties could not be verified", code: code)))
            return
        }
        let state = xWingState(keyAlias)
        if let failure = state.failure {
            completion(.success(SignatureResult(error: failure.message, code: failure.code)))
            return
        }
        let record: MLDSAKeyRecord?
        let classical: ClassicalKey?
        do {
            record = try MLDSAKeyStore.record(keyAlias)
            classical = record == nil ? try classicalKey(keyAlias) : nil
        } catch {
            completion(.success(SignatureResult(error: "Key records temporarily unavailable", code: .notAvailable)))
            return
        }

        if (record != nil || classical == .ec || classical == .rsa) && isInvalidatedByEnrollmentChange(keyAlias) {
            completion(.success(SignatureResult(signature: nil, signatureBytes: nil, publicKey: nil, error: Self.keyInvalidatedMessage, code: .keyInvalidated)))
            return
        }

        let prompt = Self.promptReason(promptMessage)
        let buttons = keyPromptButtons(
            keyAlias: keyAlias,
            cancel: config?.cancelButtonText,
            fallback: config?.fallbackButtonText,
            allowDeviceCredentials: config?.allowDeviceCredentials == true
        )
        let authType = resolveAuthenticationType(keyAlias: keyAlias)
        if let record {
            performMlDsaSigning(record: record, keyAlias: keyAlias, dataToSign: dataToSign, prompt: prompt, buttons: buttons, signatureFormat: signatureFormat, keyFormat: keyFormat, authenticationType: authType, completion: completion)
            return
        }

#if os(iOS)
        if classical == .legacyRSA {
            migrateToSecureEnclave(prompt: prompt, cancelTitle: config?.cancelButtonText) { result in
                switch result {
                case .success:
                    let migratedAuthType = self.resolveAuthenticationType(keyAlias: keyAlias)
                    self.performRsaSigning(keyAlias: keyAlias, dataToSign: dataToSign, prompt: prompt, buttons: buttons, signatureFormat: signatureFormat, keyFormat: keyFormat, authenticationType: migratedAuthType, completion: completion)
                case .failure(let failure):
                    completion(.success(SignatureResult(signature: nil, signatureBytes: nil, publicKey: nil, error: "Migration Error: \(failure.message)", code: failure.code)))
                }
            }
            return
        }
#endif
        if classical == .rsa {
            performRsaSigning(keyAlias: keyAlias, dataToSign: dataToSign, prompt: prompt, buttons: buttons, signatureFormat: signatureFormat, keyFormat: keyFormat, authenticationType: authType, completion: completion)
        } else {
            performEcSigning(keyAlias: keyAlias, dataToSign: dataToSign, prompt: prompt, buttons: buttons, signatureFormat: signatureFormat, keyFormat: keyFormat, authenticationType: authType, completion: completion)
        }
    }

#if os(iOS)
    private struct MigrationFailure: Error {
        let code: BiometricError
        let message: String
    }

    private func migrateToSecureEnclave(prompt: String, cancelTitle: String?, completion: @escaping (Result<Void, MigrationFailure>) -> Void) {
        // Authenticate and read the unencrypted v2.x RSA key first, before
        // creating any Secure Enclave key or mutating metadata, so cancelling
        // or failing the prompt leaves Keychain state completely untouched.
        let context = LAContext()
        context.localizedReason = prompt
        // Legacy v2.x keys are biometric-only, and the Keychain read below
        // only returns an OSStatus, so hide the fallback button.
        context.localizedFallbackTitle = ""
        Self.applyCancelTitle(cancelTitle, to: context)

        var readQuery = legacyUnwrappedRsaKeyQuery()
        readQuery[kSecReturnData as String] = true
        readQuery[kSecUseAuthenticationContext as String] = context

        var rsaItem: CFTypeRef?
        let status = SecItemCopyMatching(readQuery as CFDictionary, &rsaItem)
        guard status == errSecSuccess else {
            let code = mapSecError(status)
            #if DEBUG
            let message = status == errSecItemNotFound
                ? "RSA private key not found in Keychain"
                : "Failed to access legacy RSA private key (\(status))"
            #else
            let message = status == errSecItemNotFound
                ? "RSA private key not found in Keychain"
                : "Failed to access legacy RSA private key"
            #endif
            completion(.failure(MigrationFailure(code: code, message: message)))
            return
        }
        guard let rawRsaPrivateKeyData = rsaItem as? Data else {
            completion(.failure(MigrationFailure(code: .unknown, message: "Failed to retrieve RSA private key data")))
            return
        }
        var rsaPrivateKeyData = SecureMemory.ownedCopy(of: rawRsaPrivateKeyData)
        defer { SecureMemory.zero(&rsaPrivateKeyData) }

        // A v2.x key predates all padding and credential markers. Clear
        // stale records from a later deleted key before creating its wrapper.
        // A failed cleanup must leave migration retryable.
        guard KeyMetadata.deviceCredentials.delete(nil), KeyMetadata.rsaPadding.delete(nil) else {
            completion(.failure(MigrationFailure(code: .notAvailable, message: "Key metadata unavailable")))
            return
        }

        let ecAccessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            [.privateKeyUsage, .biometryAny],
            nil
        )

        guard let ecAccessControl else {
            completion(.failure(MigrationFailure(code: .unknown, message: "Failed to create access control for EC key")))
            return
        }

        func rollback() {
            guard AppleKeychain.removeClassicalKeys(ec: ecQuery(nil),
                rsa: [wrappedRsaQuery(nil, dataProtection: false)]) else { return }
            _ = InvalidationSetting.delete(nil)
            _ = KeyMetadata.requireAuthentication.delete(nil)
            _ = KeyMetadata.rsaPublicKey.delete(nil)
        }

        let ecTag = Constants.ecKeyAlias(nil)
        let ecKeyAttributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecAttrAccessControl as String: ecAccessControl,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: ecTag
            ]
        ]

        var error: Unmanaged<CFError>?
        guard let ecPrivateKey = SecKeyCreateRandomKey(ecKeyAttributes as CFDictionary, &error) else {
            #if DEBUG
            let msg = error?.takeRetainedValue().localizedDescription ?? "Unknown error"
            let message = "Error generating EC key: \(msg)"
            #else
            _ = error?.takeRetainedValue()
            let message = "Error generating EC key"
            #endif
            rollback()
            completion(.failure(MigrationFailure(code: .unknown, message: message)))
            return
        }

        guard let ecPublicKey = SecKeyCopyPublicKey(ecPrivateKey) else {
            rollback()
            completion(.failure(MigrationFailure(code: .unknown, message: "Error getting EC public key")))
            return
        }

        let algorithm: SecKeyAlgorithm = .eciesEncryptionStandardX963SHA256AESGCM
        guard SecKeyIsAlgorithmSupported(ecPublicKey, .encrypt, algorithm) else {
            rollback()
            completion(.failure(MigrationFailure(code: .unknown, message: "EC encryption algorithm not supported")))
            return
        }

        guard let encryptedRSAKeyData = SecKeyCreateEncryptedData(ecPublicKey, algorithm, rsaPrivateKeyData as CFData, &error) as Data? else {
            #if DEBUG
            let msg = error?.takeRetainedValue().localizedDescription ?? "Unknown error"
            let message = "Error encrypting RSA private key: \(msg)"
            #else
            _ = error?.takeRetainedValue()
            let message = "Error encrypting RSA private key"
            #endif
            rollback()
            completion(.failure(MigrationFailure(code: .unknown, message: message)))
            return
        }

        let wrappedQuery = wrappedRsaQuery(nil, dataProtection: false)
        guard AppleKeychain.remove(wrappedQuery) else {
            rollback()
            completion(.failure(MigrationFailure(code: .notAvailable, message: "Failed to prepare wrapped RSA Keychain slot")))
            return
        }

        var encryptedKeyAttributes = wrappedQuery
        encryptedKeyAttributes[kSecValueData as String] = encryptedRSAKeyData
        encryptedKeyAttributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        encryptedKeyAttributes[kSecAttrSynchronizable as String] = kCFBooleanFalse
        let storeStatus = SecItemAdd(encryptedKeyAttributes as CFDictionary, nil)
        guard storeStatus == errSecSuccess else {
            rollback()
            completion(.failure(MigrationFailure(code: mapSecError(storeStatus), message: "Error storing encrypted RSA private key in Keychain")))
            return
        }

        let rsaPrivateKeyAttrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate
        ]
        // Migration always produces a `.biometryAny` key, so it is interactive
        // regardless of any record left behind by a previous key on this alias.
        guard InvalidationSetting.save(false, userAlias: nil),
              RequireAuthenticationSetting.save(nil, requiresAuthentication: true),
              let rsaPrivateKey = SecKeyCreateWithData(rsaPrivateKeyData as CFData, rsaPrivateKeyAttrs as CFDictionary, nil),
              let rsaPublicKey = SecKeyCopyPublicKey(rsaPrivateKey),
              RsaPublicKeyStore.save(nil, publicKey: rsaPublicKey) else {
            rollback()
            completion(.failure(MigrationFailure(code: .notAvailable, message: "Failed to record migrated RSA key metadata")))
            return
        }

        let source = legacyUnwrappedRsaKeyQuery()
        guard AppleKeychain.finishRsaMigration(
            deleteSource: { try AppleKeychain.delete(source) },
            sourceExists: { try !AppleKeychain.attributes(source).isEmpty },
            rollback: rollback
        ) else {
            completion(.failure(MigrationFailure(code: .notAvailable, message: "Failed to remove legacy RSA key after migration")))
            return
        }

        completion(.success(()))
    }
#endif

    func decrypt(
        payload: String,
        keyAlias: String?,
        payloadFormat: PayloadFormat,
        config: DecryptConfig?,
        promptMessage: String?,
        completion: @escaping (Result<DecryptResult, Error>) -> Void
    ) {
        // A blank payload holds no ciphertext. Reject it before any prompt, as
        // Android does, instead of authenticating and then failing to decrypt.
        if payload.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            completion(.success(DecryptResult(decryptedData: nil, error: "Payload is required", code: .invalidInput)))
            return
        }
        // Bound encoded input length before allocating the decoded buffer (hex
        // is 2x raw bytes; wrapped base64 may add line breaks).
        let maxEncodedBytes = Self.maxPayloadBytes * 2 + (Self.maxPayloadBytes / 16)
        if payload.utf8.count > maxEncodedBytes {
            completion(.success(DecryptResult(decryptedData: nil, error: "Payload exceeds maximum size of \(Self.maxPayloadBytes) bytes", code: .invalidInput)))
            return
        }
        // Decode it up front too, so malformed input is reported before any key
        // access or prompt.
        guard let ciphertext = parsePayload(payload, format: payloadFormat), !ciphertext.isEmpty else {
            completion(.success(DecryptResult(decryptedData: nil, error: "Invalid payload", code: .invalidInput)))
            return
        }
        if ciphertext.count > Self.maxPayloadBytes {
            completion(.success(DecryptResult(decryptedData: nil, error: "Payload exceeds maximum size of \(Self.maxPayloadBytes) bytes", code: .invalidInput)))
            return
        }

        decryptCiphertext(ciphertext, keyAlias: keyAlias, config: config, promptMessage: promptMessage, asText: true, completion: completion)
    }

    /// Decrypts `ciphertext` with the key stored for `keyAlias`: what `decrypt`
    /// and `decryptBytes` share once the payload is decoded. `asText` says
    /// which of the two results the caller gets (see `decryptedResult`).
    private func decryptCiphertext(
        _ ciphertext: Data,
        keyAlias: String?,
        config: DecryptConfig?,
        promptMessage: String?,
        asText: Bool,
        completion: @escaping (Result<DecryptResult, Error>) -> Void
    ) {
        AppleKeyOperations.submit(completion) { done in
            self.runDecryptCiphertext(ciphertext, keyAlias: keyAlias, config: config, promptMessage: promptMessage, asText: asText, completion: done)
        }
    }

    private func runDecryptCiphertext(
        _ ciphertext: Data,
        keyAlias: String?,
        config: DecryptConfig?,
        promptMessage: String?,
        asText: Bool,
        completion: @escaping (Result<DecryptResult, Error>) -> Void
    ) {
        if ciphertext.count > Self.maxPayloadBytes {
            completion(.success(DecryptResult(error: "Payload exceeds maximum size of \(Self.maxPayloadBytes) bytes", code: .invalidInput)))
            return
        }
        let info = config?.info?.data ?? Data()
        guard info.count <= Self.maxHpkeInfoBytes else {
            completion(.success(DecryptResult(error: "info must be at most \(Self.maxHpkeInfoBytes) bytes", code: .invalidInput)))
            return
        }
        let allowLegacyRsaPkcs1 = config?.allowLegacyRsaPkcs1 != false

        // An X-Wing key is the alias's decryption key, whatever signs for it,
        // and its only one: nothing below is tried for such an alias, so a
        // classical ciphertext sent to it is refused rather than opened with
        // the signing key.
        do {
            try separateLegacyMetadata(keyAlias)
        } catch {
            completion(.success(DecryptResult(error: "Key metadata unavailable", code: .notAvailable)))
            return
        }
        if let requirements = config?.keyUseRequirements,
           let code = keyUseFailure(keyAlias, requirements) {
            completion(.success(DecryptResult(error: "Required key properties could not be verified", code: code)))
            return
        }
        let state = xWingState(keyAlias)
        if let failure = state.failure {
            completion(.success(DecryptResult(error: failure.message, code: failure.code)))
            return
        }
        if case .ready(let xWingPublicKey, let upgrade) = state {
            guard XWingEngine.isAvailable else {
                completion(.success(DecryptResult(error: Self.xWingUnsupportedMessage, code: .notSupported)))
                return
            }
            performXWingDecryption(
                keyAlias: keyAlias,
                publicKey: xWingPublicKey,
                upgrade: upgrade,
                payload: ciphertext,
                info: info,
                prompt: Self.promptReason(promptMessage),
                cancelTitle: config?.cancelButtonText,
                asText: asText,
                completion: completion
            )
            return
        }

        let classical: ClassicalKey?
        do {
            if try MLDSAKeyStore.exists(keyAlias) {
                completion(.success(DecryptResult(decryptedData: nil, error: "ML-DSA keys can only sign", code: .notSupported)))
                return
            }
            classical = try classicalKey(keyAlias)
        } catch {
            completion(.success(DecryptResult(error: "Key records temporarily unavailable", code: .notAvailable)))
            return
        }

        // No classical operation, including the first decryption of a
        // legacy unwrapped RSA key, can bind HPKE info.
        if !info.isEmpty {
            completion(.success(classical != nil
                ? DecryptResult(error: "info is only supported for X-Wing keys", code: .invalidInput)
                : DecryptResult(error: "Key not found", code: .keyNotFound)))
            return
        }

        let prompt = Self.promptReason(promptMessage)
        let buttons = keyPromptButtons(
            keyAlias: keyAlias,
            cancel: config?.cancelButtonText,
            fallback: config?.fallbackButtonText,
            allowDeviceCredentials: config?.allowDeviceCredentials == true
        )
        let authType = resolveAuthenticationType(keyAlias: keyAlias)

        if (classical == .ec || classical == .rsa) && isInvalidatedByEnrollmentChange(keyAlias) {
            completion(.success(DecryptResult(decryptedData: nil, error: Self.keyInvalidatedMessage, code: .keyInvalidated)))
            return
        }

#if os(iOS)
        if classical == .legacyRSA {
            migrateToSecureEnclave(prompt: prompt, cancelTitle: config?.cancelButtonText) { result in
                switch result {
                case .success:
                    let migratedAuthType = self.resolveAuthenticationType(keyAlias: keyAlias)
                    self.performRsaDecryption(keyAlias: keyAlias, ciphertext: ciphertext, prompt: prompt, buttons: buttons, authenticationType: migratedAuthType, allowLegacyRsaPkcs1: allowLegacyRsaPkcs1, asText: asText, completion: completion)
                case .failure(let failure):
                    completion(.success(DecryptResult(decryptedData: nil, error: "Migration Error: \(failure.message)", code: failure.code)))
                }
            }
            return
        }
#endif
        if classical == .rsa {
            performRsaDecryption(keyAlias: keyAlias, ciphertext: ciphertext, prompt: prompt, buttons: buttons, authenticationType: authType, allowLegacyRsaPkcs1: allowLegacyRsaPkcs1, asText: asText, completion: completion)
        } else {
            performEcDecryption(keyAlias: keyAlias, ciphertext: ciphertext, prompt: prompt, buttons: buttons, authenticationType: authType, asText: asText, completion: completion)
        }
    }

    func deleteKeys(keyAlias: String?, completion: @escaping (Result<Bool, Error>) -> Void) {
        AppleKeyOperations.submit(completion) { done in
            do {
                try self.separateLegacyMetadata(keyAlias)
                done(.success(self.deleteExistingKeys(keyAlias)))
            } catch {
                done(.success(false))
            }
        }
    }

    func deleteAllKeys(completion: @escaping (Result<Bool, Error>) -> Void) {
        AppleKeyOperations.submit(completion) { done in
            do {
                // Delete by account on both macOS keychains and include
                // interrupted creations and orphan records in the inventory.
                let aliases = try self.keyAliases()
                var success = true
                for alias in aliases {
                    if !self.deleteExistingKeys(alias) { success = false }
                }
                if success, XWingSeedStore.hasEntitlement { success = XWingSeedStore.deleteAll() }
                // Retain policy metadata if any signer survived the sweep.
                guard success, try self.keyAliases().isEmpty else {
                    done(.success(false))
                    return
                }
                done(.success(try self.removeOrphanMetadata()))
            } catch {
                done(.success(false))
            }
        }
    }

    func getKeyInfo(keyAlias: String?, checkValidity: Bool, keyFormat: KeyFormat, completion: @escaping (Result<KeyInfo, Error>) -> Void) {
        AppleKeyOperations.submit(completion) { done in
            self.runGetKeyInfo(keyAlias: keyAlias, checkValidity: checkValidity, keyFormat: keyFormat, completion: done)
        }
    }

    private func runGetKeyInfo(keyAlias: String?, checkValidity: Bool, keyFormat: KeyFormat, completion: @escaping (Result<KeyInfo, Error>) -> Void) {
        do {
            try separateLegacyMetadata(keyAlias)
        } catch {
            completion(.failure(PigeonError(code: "notAvailable", message: "Key metadata unavailable", details: nil)))
            return
        }
        let state = xWingState(keyAlias)
        if case .unavailable = state {
            completion(.failure(PigeonError(code: "notAvailable", message: "Key records temporarily unavailable", details: nil)))
            return
        }
        if case .incomplete = state {
            completion(.success(KeyInfo(exists: true, isValid: checkValidity ? false : nil,
                isHybridMode: true, decryptionAlgorithm: .xWing)))
            return
        }
        let completion = describingXWingKey(before: completion, state: state, keyFormat: keyFormat,
            checkValidity: checkValidity)

        // An ML-DSA key is its own Secure Enclave key, with no EC key next to
        // it. Its record holds everything reported here, so nothing prompts.
        let record: MLDSAKeyRecord?
        let ecKey: SecKey?
        let rsaKeyExists: Bool
        let rsaPublicKey: SecKey?
        let hasLegacyRsa: Bool
        do {
            record = try MLDSAKeyStore.record(keyAlias)
            ecKey = record == nil ? try AppleKeychain.keyReference(ecQuery(keyAlias)) : nil
            rsaKeyExists = try ecKey != nil && hasRsaKey(keyAlias)
            rsaPublicKey = rsaKeyExists ? try RsaPublicKeyStore.load(keyAlias) : nil
#if os(iOS)
            hasLegacyRsa = record == nil && ecKey == nil && keyAlias == nil
                ? try hasLegacyUnwrappedRsaKeyForMigration()
                : false
#else
            hasLegacyRsa = false
#endif
        } catch {
            completion(.failure(PigeonError(code: "notAvailable", message: "Key records temporarily unavailable", details: nil)))
            return
        }
        if let record {
            let policy = keyPolicy(keyAlias)
            completion(.success(KeyInfo(
                exists: true,
                isValid: checkValidity ? !isInvalidatedByEnrollmentChange(keyAlias) : nil,
                keyType: Self.keyType(for: record.parameterSet),
                isHybridMode: false,
                publicKey: formatSpki(record.subjectPublicKeyInfo, format: keyFormat),
                securityLevel: .secureEnclave,
                requiresAuthentication: policy.requiresAuthentication,
                invalidatedByBiometricEnrollment: policy.invalidatedByBiometricEnrollment,
                allowsDeviceCredentials: policy.allowsDeviceCredentials,
                unlockedDeviceRequired: policy.unlockedDeviceRequired
            )))
            return
        }

        guard let ecKey else {
#if os(iOS)
            if hasLegacyRsa {
                completion(.success(KeyInfo(
                    exists: true,
                    isValid: checkValidity ? !isInvalidatedByEnrollmentChange(keyAlias) : nil,
                    keyType: .rsa2048,
                    isHybridMode: false,
                    decryptionAlgorithm: .classical,
                    securityLevel: .software,
                    requiresAuthentication: true
                )))
                return
            }
#endif
            completion(.success(KeyInfo(exists: false)))
            return
        }

        // Determine validity
        let isValid: Bool? = checkValidity ? !isInvalidatedByEnrollmentChange(keyAlias) : nil
        let policy = keyPolicy(keyAlias)

        // For EC-only mode
        if !rsaKeyExists {
            guard let ecPublicKey = SecKeyCopyPublicKey(ecKey) else {
                completion(.success(KeyInfo(
                    exists: true,
                    isValid: isValid,
                    keyType: .ecdsaP256,
                    isHybridMode: false,
                    decryptionAlgorithm: .classical,
                    securityLevel: .secureEnclave,
                    requiresAuthentication: policy.requiresAuthentication,
                    invalidatedByBiometricEnrollment: policy.invalidatedByBiometricEnrollment,
                    allowsDeviceCredentials: policy.allowsDeviceCredentials,
                    unlockedDeviceRequired: policy.unlockedDeviceRequired
                )))
                return
            }

            let publicKeyStr = formatKey(ecPublicKey, format: keyFormat)

            completion(.success(KeyInfo(
                exists: true,
                isValid: isValid,
                keyType: .ecdsaP256,
                isHybridMode: false,
                publicKey: publicKeyStr,
                decryptingPublicKey: nil,
                // The Secure Enclave key does ECIES itself.
                decryptionAlgorithm: .classical,
                securityLevel: .secureEnclave,
                requiresAuthentication: policy.requiresAuthentication,
                invalidatedByBiometricEnrollment: policy.invalidatedByBiometricEnrollment,
                allowsDeviceCredentials: policy.allowsDeviceCredentials,
                unlockedDeviceRequired: policy.unlockedDeviceRequired
            )))
            return
        }

        // RSA mode: the RSA key both signs and decrypts. The Secure Enclave EC key
        // only wraps it, so this is not hybrid mode (separate signing and
        // decryption keys) as `KeyInfo.isHybridMode` defines it.
        //
        // A key from before the public key was persisted can't say its size
        // until it is next used, but it also predates RSA-3072.
        completion(.success(KeyInfo(
            exists: true,
            isValid: isValid,
            keyType: rsaPublicKey.flatMap { Self.rsaKeyType(bits: SecKeyGetBlockSize($0) * 8) } ?? .rsa2048,
            isHybridMode: false,
            publicKey: rsaPublicKey.map { formatKey($0, format: keyFormat) },
            decryptingPublicKey: nil,
            decryptionAlgorithm: .classical,
            securityLevel: .software,
            requiresAuthentication: policy.requiresAuthentication,
            invalidatedByBiometricEnrollment: policy.invalidatedByBiometricEnrollment,
            allowsDeviceCredentials: policy.allowsDeviceCredentials,
            unlockedDeviceRequired: policy.unlockedDeviceRequired
        )))
    }

    /// The key's effective user-authentication policy, read from the records
    /// saved when it was created. The enrollment and device-credential settings
    /// don't apply to a key that needs no authentication, so they are nil then.
    private func keyPolicy(_ keyAlias: String?) -> (
        requiresAuthentication: Bool?,
        invalidatedByBiometricEnrollment: Bool?,
        allowsDeviceCredentials: Bool?,
        unlockedDeviceRequired: Bool?
    ) {
        // Before 13.0 the explicit flag was absent. A Secure Enclave key
        // created with an access control can return the same accessibility
        // attribute for both interactive and silent keys. Preserve unknown.
        let required = RequireAuthenticationSetting.read(keyAlias)
        guard required == true else {
            let unlocked = try? AppleKeyPolicy.flag(KeyMetadata.unlockedDevice.read(keyAlias))
            return (required, nil, nil, required == false ? unlocked : nil)
        }
        return (true, InvalidationSetting.load(keyAlias), DeviceCredentialsSetting.read(keyAlias), true)
    }

    func listKeyAliases(completion: @escaping (Result<[String?], Error>) -> Void) {
        AppleKeyOperations.submit(completion) { done in
            do {
                let aliases = try self.keyAliases()
                let sorted: [String?] = aliases.compactMap { $0 }.sorted()
                done(.success((aliases.contains(nil) ? [nil] : []) + sorted))
            } catch {
                done(.failure(PigeonError(code: "notAvailable", message: "Could not list key aliases", details: nil)))
            }
        }
    }

    func simplePrompt(
        promptMessage: String,
        config: SimplePromptConfig?,
        completion: @escaping (Result<SimplePromptResult, Error>) -> Void
    ) {
        let allowDeviceCredentials = config?.allowDeviceCredentials ?? false
        let policy: LAPolicy = allowDeviceCredentials
            ? .deviceOwnerAuthentication
            : .deviceOwnerAuthenticationWithBiometrics

        let buttons = PromptButtons(
            cancel: config?.cancelButtonText,
            fallback: config?.fallbackButtonText,
            allowDeviceCredentials: allowDeviceCredentials
        )
        let context = Self.promptContext(buttons: buttons, allowDeviceCredentials: allowDeviceCredentials)

        var laError: NSError?
        guard context.canEvaluatePolicy(policy, error: &laError) else {
            let errorCode = mapLAError(laError)
            let errorMsg = laError?.localizedDescription ?? "Biometric authentication not available"
            completion(.success(SimplePromptResult(
                success: false,
                error: errorMsg,
                code: errorCode
            )))
            return
        }

        let authType = inferAuthenticationType(allowDeviceCredentials: allowDeviceCredentials)

        context.evaluatePolicy(policy, localizedReason: Self.promptReason(promptMessage)) { success, error in
            DispatchQueue.main.async {
                if success {
                    completion(.success(SimplePromptResult(
                        success: true,
                        error: nil,
                        code: .success,
                        authenticationType: authType
                    )))
                } else {
                    let nsError = error as NSError?
                    let errorCode = buttons.outcome(self.mapLAError(nsError))
                    let errorMsg = error?.localizedDescription ?? "Authentication failed"
                    completion(.success(SimplePromptResult(
                        success: false,
                        error: errorMsg,
                        code: errorCode
                    )))
                }
            }
        }
    }

    func isDeviceLockSet(completion: @escaping (Result<Bool, Error>) -> Void) {
        let context = LAContext()
        var error: NSError?
        let canEvaluate = context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error)
        if canEvaluate {
            completion(.success(true))
        } else if let error = error, error.code == LAError.passcodeNotSet.rawValue {
            completion(.success(false))
        } else {
            // Policy can't be evaluated for other reasons (e.g. very old device),
            // but a passcode may still be set. Default to true to avoid false negatives.
            completion(.success(true))
        }
    }

    func supportedKeyTypes(typesToCheck: [KeyType]?, completion: @escaping (Result<[KeyType], Error>) -> Void) {
        // The first ML-DSA check generates a throwaway Secure Enclave key.
        DispatchQueue.global(qos: .userInitiated).async {
            let types = Self.unique(typesToCheck ?? Self.allValues(KeyType.init(rawValue:)))
            completion(.success(types.filter(Self.isSupported)))
        }
    }

    /// Every value of a generated enum, in declaration order. The generated
    /// enums number their cases from zero and aren't `CaseIterable`.
    fileprivate static func allValues<T>(_ value: (Int) -> T?) -> [T] {
        var values: [T] = []
        while let next = value(values.count) {
            values.append(next)
        }
        return values
    }

    /// `values` without repetitions, in their first order.
    fileprivate static func unique<T: Hashable>(_ values: [T]) -> [T] {
        var seen = Set<T>()
        return values.filter { seen.insert($0).inserted }
    }

    /// Whether `createKeys` creates a key of exactly this type here.
    private static func isSupported(_ type: KeyType) -> Bool {
        switch type {
        case .rsa2048, .ecdsaP256, .rsa3072:
            // Each of these needs a Secure Enclave P-256 key: the signing key
            // itself, or the key that wraps the RSA key. Macs without a T2
            // chip or Apple silicon have no Secure Enclave.
            return SecureEnclave.isAvailable
        case .ecdsaP384:
            // The Secure Enclave only holds P-256 keys.
            return false
        case .mlDsa65, .mlDsa87:
            return mlDsaParameterSet(for: type).map(MLDSAEngine.isAvailable) ?? false
        }
    }

    /// What `createKeys` creates for a request: the signing key's type, and
    /// what the alias decrypts with, if the request asked for decryption.
    struct KeySelection: Equatable {
        let keyType: KeyType
        let decryptionAlgorithm: DecryptionAlgorithm?
    }

    static func isHardwareBacked(_ type: KeyType) -> Bool {
        switch type {
        case .ecdsaP256, .mlDsa65, .mlDsa87:
            return true
        case .rsa2048, .rsa3072, .ecdsaP384:
            return false
        }
    }

    /// Picks what `createKeys` creates from its two preference lists.
    ///
    /// The key type decides first: the result is the first of `keyTypes` the
    /// device supports that can decrypt with one of `decryptionAlgorithms`,
    /// with the first algorithm that works for it. X-Wing works beside every
    /// type, where the device has it; classical decryption only with RSA and
    /// P-256 keys. With no algorithm asked for, it is simply the first
    /// supported type. Nil if nothing in the lists can be created.
    ///
    /// The checks are only made when the answer matters: the first ML-DSA
    /// check generates a throwaway Secure Enclave key, and the first X-Wing
    /// check runs its self-tests.
    static func selectKey(
        keyTypes: [KeyType],
        decryptionAlgorithms: [DecryptionAlgorithm],
        requireHardwareBacked: Bool = false,
        isKeyTypeSupported: (KeyType) -> Bool = BiometricSignaturePlugin.isSupported,
        isXWingSupported: () -> Bool = { BiometricSignaturePlugin.isXWingSupported }
    ) -> KeySelection? {
        for keyType in keyTypes where (!requireHardwareBacked || isHardwareBacked(keyType)) && isKeyTypeSupported(keyType) {
            if decryptionAlgorithms.isEmpty {
                return KeySelection(keyType: keyType, decryptionAlgorithm: nil)
            }
            for algorithm in decryptionAlgorithms {
                let works: Bool
                switch algorithm {
                case .xWing:
                    works = isXWingSupported()
                case .classical:
                    works = canDecrypt(keyType)
                }
                if works {
                    return KeySelection(keyType: keyType, decryptionAlgorithm: algorithm)
                }
            }
        }
        return nil
    }

    /// What `createKeys` reports when nothing in its preference lists can be
    /// created here.
    static func unsupportedRequestMessage(
        keyTypes: [KeyType],
        decryptionAlgorithms: [DecryptionAlgorithm],
        requireHardwareBacked: Bool = false
    ) -> String {
        let types = keyTypes.map { "\($0)" }.joined(separator: ", ")
        let hardwareQualifier = requireHardwareBacked ? "hardware-backed " : ""
        if decryptionAlgorithms.isEmpty {
            // One type: say why, as before.
            if !requireHardwareBacked, keyTypes.count == 1, let only = keyTypes.first {
                return unsupportedMessage(only)
            }
            return "None of the requested \(hardwareQualifier)key types (\(types)) is supported on this device"
        }
        let algorithms = decryptionAlgorithms.map { "\($0)" }.joined(separator: ", ")
        return "No requested \(hardwareQualifier)key type (\(types)) is supported on this device together with a requested decryption algorithm (\(algorithms))"
    }

    /// The `KeyType` of an ML-DSA parameter set.
    private static func keyType(for parameterSet: MLDSAParameterSet) -> KeyType {
        switch parameterSet {
        case .mlDsa65:
            return .mlDsa65
        case .mlDsa87:
            return .mlDsa87
        }
    }

    /// The `KeyType` of an RSA key with a modulus of `bits`, if it is one the
    /// plugin creates.
    private static func rsaKeyType(bits: Int) -> KeyType? {
        switch bits {
        case 2048:
            return .rsa2048
        case 3072:
            return .rsa3072
        default:
            return nil
        }
    }

    private static func unsupportedMessage(_ type: KeyType) -> String {
        switch type {
        case .ecdsaP384:
            return "ECDSA P-384 keys are not supported on iOS and macOS: the Secure Enclave only holds P-256 keys"
        case .mlDsa65, .mlDsa87:
            return "\(MLDSAUnavailableError())"
        case .rsa2048, .ecdsaP256, .rsa3072:
            return "This device has no Secure Enclave, which every key on iOS and macOS needs"
        }
    }

    /// Whether a key of this type can decrypt. RSA keys decrypt themselves and
    /// the P-256 key does ECIES; the other types only sign.
    private static func canDecrypt(_ type: KeyType) -> Bool {
        switch type {
        case .rsa2048, .ecdsaP256, .rsa3072:
            return true
        case .ecdsaP384, .mlDsa65, .mlDsa87:
            return false
        }
    }

    private static func mlDsaParameterSet(for type: KeyType) -> MLDSAParameterSet? {
        switch type {
        case .mlDsa65:
            return .mlDsa65
        case .mlDsa87:
            return .mlDsa87
        case .rsa2048, .ecdsaP256, .rsa3072, .ecdsaP384:
            return nil
        }
    }

    /// The modulus size of the RSA key this type creates, if it creates one.
    private static func rsaKeySizeInBits(for type: KeyType) -> Int? {
        switch type {
        case .rsa2048:
            return 2048
        case .rsa3072:
            return 3072
        case .ecdsaP256, .ecdsaP384, .mlDsa65, .mlDsa87:
            return nil
        }
    }

    func mapLAError(_ error: NSError?) -> BiometricError {
        guard let error = error else { return .unknown }

        switch Int32(error.code) {
        case kLAErrorUserCancel:
            return .userCanceled
        case kLAErrorSystemCancel:
            return .systemCanceled
        case kLAErrorUserFallback:
            return .userFallback
        // The last two are macOS only: biometry comes from an accessory, such
        // as a Touch ID keyboard, that isn't paired or connected.
        case kLAErrorBiometryNotAvailable, kLAErrorBiometryNotPaired, kLAErrorBiometryDisconnected:
            return .notAvailable
        case kLAErrorBiometryNotEnrolled:
            return .notEnrolled
        case kLAErrorBiometryLockout:
            return .lockedOut
        case kLAErrorAuthenticationFailed:
            return .authenticationFailed
        case kLAErrorAppCancel:
            return .systemCanceled
        case kLAErrorNotInteractive:
            return .notInteractive
        case kLAErrorPasscodeNotSet:
            return .passcodeNotSet
        case kLAErrorInvalidContext:
            return .promptError
        // Newer iOS surfaces these under the LA domain without matching a
        // public LAError constant; mapped from observed production events.
        case -1018:
            // biometry not available *for this app* (permission/entitlement).
            return .notAvailable
        case -1000:
            return .authenticationFailed
        default:
            return .unknown
        }
    }

    private func mapSecError(_ status: OSStatus) -> BiometricError {
        switch status {
        case errSecUserCanceled, -128:
            return .userCanceled
        case errSecAuthFailed:
            return .authenticationFailed
        case errSecInteractionNotAllowed, errSecNotAvailable:
            return .notAvailable
        case -25300:
            return .keyNotFound
        default:
            if status < 0 && status > -100 {
                return mapLAError(NSError(domain: LAErrorDomain, code: Int(status), userInfo: nil))
            }
            return .unknown
        }
    }

    // MARK: - Private Implementations

    /// Whether a modern signer exists for the alias: an EC key (the signing key
    /// in EC mode, the wrapping key in RSA mode) or an ML-DSA key.
    private func hasModernSigner(_ keyAlias: String?) throws -> Bool {
        try AppleKeychain.contains(ecQuery(keyAlias)) || MLDSAKeyStore.exists(keyAlias)
    }

    /// Whether any key exists for the alias, including wrapped RSA blobs and
    /// unmigrated iOS v2.x RSA keys.
    private func hasAnyKey(_ keyAlias: String?) throws -> Bool {
        if try hasModernSigner(keyAlias) || hasRsaKey(keyAlias) { return true }
#if os(iOS)
        if keyAlias == nil, try hasLegacyUnwrappedRsaKeyForMigration() { return true }
#endif
        return false
    }

    private enum ClassicalKey { case ec, rsa, legacyRSA }

    /// Resolve routing once. A failed lookup must never route an RSA operation
    /// to its EC wrapper or attempt a legacy migration on an occupied alias.
    private func classicalKey(_ alias: String?) throws -> ClassicalKey? {
        if try hasRsaKey(alias) { return .rsa }
        if try AppleKeychain.contains(ecQuery(alias)) { return .ec }
#if os(iOS)
        if alias == nil, try hasLegacyUnwrappedRsaKeyForMigration() { return .legacyRSA }
#endif
        return nil
    }

#if os(iOS)
    private func legacyUnwrappedRsaKeyQuery() -> [String: Any] {
        [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Constants.biometricKeyAlias(nil).data(using: .utf8)!,
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate
        ]
    }

    /// Detects whether a v2.x-era unwrapped RSA private key still lives in the
    /// keychain under the default `biometric_key` tag without prompting.
    private func hasLegacyUnwrappedRsaKeyForMigration() throws -> Bool {
        try AppleKeychain.contains(legacyUnwrappedRsaKeyQuery())
    }
#endif

    private func performKeyGeneration(
        keyAlias: String?,
        useDeviceCredentials: Bool,
        biometryCurrentSet: Bool,
        enrollment: Data?,
        keyType: KeyType,
        keyFormat: KeyFormat,
        authenticationType: AuthenticationType? = nil,
        requireAuthentication: Bool = true,
        unlockedDeviceRequired: Bool = false,
        completion: (Result<KeyCreationResult, Error>) -> Void
    ) {
        // Access Control.
        //
        // When `requireAuthentication` is false we deliberately omit any
        // user-presence/biometry flag so the Secure Enclave key can be used to
        // sign/decrypt without a prompt, and relax accessibility to
        // `AfterFirstUnlock` (or `WhenUnlocked` when `unlockedDeviceRequired` is
        // requested) so it does not require a device passcode to be set.
        let secAccessible: CFString
        if requireAuthentication {
            secAccessible = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        } else if unlockedDeviceRequired {
            secAccessible = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        } else {
            secAccessible = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        }
        let flags: SecAccessControlCreateFlags = requireAuthentication
            ? [.privateKeyUsage, useDeviceCredentials ? .userPresence : (biometryCurrentSet ? .biometryCurrentSet : .biometryAny)]
            : [.privateKeyUsage]
        guard let accessControl = SecAccessControlCreateWithFlags(kCFAllocatorDefault, secAccessible, flags, nil) else {
            completion(.success(KeyCreationResult(publicKey: nil, publicKeyBytes: nil, error: "Failed to create access control", code: .unknown)))
            return
        }

        // What to generate. `createKeys` has already rejected the types this
        // platform can't create; checking again here keeps a type that gets
        // this far from ever turning into another algorithm.
        let rsaKeySizeInBits = Self.rsaKeySizeInBits(for: keyType)
        if let parameterSet = Self.mlDsaParameterSet(for: keyType) {
            performMlDsaKeyGeneration(
                parameterSet: parameterSet,
                keyAlias: keyAlias,
                accessControl: accessControl,
                secAccessible: secAccessible,
                useDeviceCredentials: useDeviceCredentials,
                biometryCurrentSet: biometryCurrentSet,
                enrollment: enrollment,
                keyFormat: keyFormat,
                authenticationType: authenticationType,
                requireAuthentication: requireAuthentication,
                completion: completion
            )
            return
        }
        guard keyType == .ecdsaP256 || rsaKeySizeInBits != nil else {
            completion(.success(KeyCreationResult(error: Self.unsupportedMessage(keyType), code: .notSupported)))
            return
        }

        // Create EC Key
        let ecTag = Constants.ecKeyAlias(keyAlias)
        let ecAttributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecAttrAccessControl as String: accessControl,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: ecTag
            ]
        ]

        var error: Unmanaged<CFError>?
        guard let ecPrivateKey = SecKeyCreateRandomKey(ecAttributes as CFDictionary, &error) else {
             #if DEBUG
             let msg = error?.takeRetainedValue().localizedDescription ?? "Unknown"
             let message = "EC Key Gen Error: \(msg)"
             #else
             _ = error?.takeRetainedValue()
             let message = "EC Key Gen Error"
             #endif
             completion(.success(KeyCreationResult(publicKey: nil, publicKeyBytes: nil, error: message, code: .unknown)))
             return
        }

        // Save metadata
        guard (!biometryCurrentSet || DomainState.save(enrollment, for: keyAlias)),
              InvalidationSetting.save(biometryCurrentSet, userAlias: keyAlias),
              DeviceCredentialsSetting.save(keyAlias, allowsDeviceCredentials: useDeviceCredentials),
              RequireAuthenticationSetting.save(keyAlias, requiresAuthentication: requireAuthentication),
              (requireAuthentication || secAccessible != kSecAttrAccessibleWhenUnlockedThisDeviceOnly ||
               KeyMetadata.unlockedDevice.save(Data([1]), for: keyAlias)) else {
            completion(.success(KeyCreationResult(error: "Failed to record key policy", code: .unknown)))
            return
        }

        guard let ecPublicKey = SecKeyCopyPublicKey(ecPrivateKey) else {
             completion(.success(KeyCreationResult(publicKey: nil, publicKeyBytes: nil, error: "EC Pub Key Error", code: .unknown)))
             return
        }

        if keyType == .ecdsaP256 {
             let keyStr = formatKey(ecPublicKey, format: keyFormat)
             let data = SecKeyCopyExternalRepresentation(ecPublicKey, &error) as Data?
             let typedData = data != nil ? FlutterStandardTypedData(bytes: data!) : nil
             completion(.success(KeyCreationResult(
                 publicKey: keyStr,
                 publicKeyBytes: typedData,
                 error: nil,
                 code: .success,
                 keyType: .ecdsaP256,
                 decryptingPublicKey: nil,
                 // The Secure Enclave key does ECIES itself.
                 decryptionAlgorithm: .classical,
                 isHybridMode: false,
                 authenticationType: authenticationType,
                 securityLevel: .secureEnclave
             )))
             return
        }

        guard let rsaKeySizeInBits else {
            completion(.success(KeyCreationResult(error: Self.unsupportedMessage(keyType), code: .notSupported)))
            return
        }

        // Check encryption support for Hybrid
        guard SecKeyIsAlgorithmSupported(ecPublicKey, .encrypt, .eciesEncryptionStandardX963SHA256AESGCM) else {
             completion(.success(KeyCreationResult(publicKey: nil, publicKeyBytes: nil, error: "ECIES not supported", code: .unknown)))
             return
        }

        // Generate RSA Key
        let rsaAttributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: rsaKeySizeInBits,
            kSecPrivateKeyAttrs as String: [kSecAttrIsPermanent as String: false]
        ]
        guard let rsaPrivateKey = SecKeyCreateRandomKey(rsaAttributes as CFDictionary, &error) else {
             completion(.success(KeyCreationResult(publicKey: nil, publicKeyBytes: nil, error: "RSA Gen Error", code: .unknown)))
             return
        }

        // Wrap RSA Private Key
        guard let rawRsaPrivateData = SecKeyCopyExternalRepresentation(rsaPrivateKey, &error) as Data? else {
             completion(.success(KeyCreationResult(publicKey: nil, publicKeyBytes: nil, error: "RSA Wrapping Error", code: .unknown)))
             return
        }
        var rsaPrivateData = SecureMemory.ownedCopy(of: rawRsaPrivateData)
        defer { SecureMemory.zero(&rsaPrivateData) }
        guard let encryptedRsa = SecKeyCreateEncryptedData(ecPublicKey, .eciesEncryptionStandardX963SHA256AESGCM, rsaPrivateData as CFData, &error) as Data? else {
             completion(.success(KeyCreationResult(publicKey: nil, publicKeyBytes: nil, error: "RSA Wrapping Error", code: .unknown)))
             return
        }

        // Save Wrapped Key
        var saveQuery = wrappedRsaQuery(keyAlias, dataProtection: Constants.useDataProtectionOnMac)
        saveQuery[kSecValueData as String] = encryptedRsa
        saveQuery[kSecAttrAccessible as String] = secAccessible
        saveQuery[kSecAttrSynchronizable as String] = kCFBooleanFalse
        guard SecItemAdd(saveQuery as CFDictionary, nil) == errSecSuccess else {
            completion(.success(KeyCreationResult(error: "Failed to store wrapped RSA key", code: .unknown)))
            return
        }
        if Constants.useDataProtectionOnMac {
            _ = AppleKeychain.remove(wrappedRsaQuery(keyAlias, dataProtection: false))
        }

        guard let rsaPublicKey = SecKeyCopyPublicKey(rsaPrivateKey) else {
             completion(.success(KeyCreationResult(publicKey: nil, publicKeyBytes: nil, error: "RSA Pub Key Error", code: .unknown)))
             return
        }
        guard RsaPublicKeyStore.save(keyAlias, publicKey: rsaPublicKey),
              RsaPaddingSetting.saveOaepOnly(keyAlias) else {
            completion(.success(KeyCreationResult(error: "Failed to record RSA key metadata", code: .unknown)))
            return
        }

        let rsaData = SecKeyCopyExternalRepresentation(rsaPublicKey, &error) as Data?
        let rsaTypedData = rsaData != nil ? FlutterStandardTypedData(bytes: rsaData!) : nil

        let rsaKeyStr = formatKey(rsaPublicKey, format: keyFormat)

        completion(.success(KeyCreationResult(
            publicKey: rsaKeyStr,
            publicKeyBytes: rsaTypedData,
            error: nil,
            code: .success,
            keyType: keyType,
            decryptionAlgorithm: .classical,
            isHybridMode: false,
            authenticationType: authenticationType,
            // The RSA key signs and decrypts in app memory once the Secure
            // Enclave key has unwrapped it.
            securityLevel: .software
        )))
    }

    /// Generates an ML-DSA key in the Secure Enclave and stores its record.
    ///
    /// The key carries the access control itself, so there is no P-256 key
    /// alongside it as there is for the other types. The per-alias settings
    /// are saved exactly as for those, which keeps invalidation detection and
    /// the reported policy the same for every key type.
    private func performMlDsaKeyGeneration(
        parameterSet: MLDSAParameterSet,
        keyAlias: String?,
        accessControl: SecAccessControl,
        secAccessible: CFString,
        useDeviceCredentials: Bool,
        biometryCurrentSet: Bool,
        enrollment: Data?,
        keyFormat: KeyFormat,
        authenticationType: AuthenticationType?,
        requireAuthentication: Bool,
        completion: (Result<KeyCreationResult, Error>) -> Void
    ) {
        let generated: (keyBlob: Data, publicKey: Data)
        do {
            generated = try MLDSAEngine.generate(parameterSet, accessControl: accessControl)
        } catch let unavailable as MLDSAUnavailableError {
            completion(.success(KeyCreationResult(error: "\(unavailable)", code: .notSupported)))
            return
        } catch {
            completion(.success(KeyCreationResult(error: "ML-DSA Key Gen Error: \(describeSigningError(error as NSError))", code: .unknown)))
            return
        }

        let record = MLDSAKeyRecord(parameterSet: parameterSet, keyBlob: generated.keyBlob, publicKey: generated.publicKey)
        guard MLDSAKeyStore.save(record, keyAlias: keyAlias, accessible: secAccessible) else {
            completion(.success(KeyCreationResult(error: "Failed to store the ML-DSA key", code: .unknown)))
            return
        }

        // Save metadata
        guard (!biometryCurrentSet || DomainState.save(enrollment, for: keyAlias)),
              InvalidationSetting.save(biometryCurrentSet, userAlias: keyAlias),
              DeviceCredentialsSetting.save(keyAlias, allowsDeviceCredentials: useDeviceCredentials),
              RequireAuthenticationSetting.save(keyAlias, requiresAuthentication: requireAuthentication),
              (requireAuthentication || secAccessible != kSecAttrAccessibleWhenUnlockedThisDeviceOnly ||
               KeyMetadata.unlockedDevice.save(Data([1]), for: keyAlias)) else {
            completion(.success(KeyCreationResult(error: "Failed to record key policy", code: .unknown)))
            return
        }

        completion(.success(KeyCreationResult(
            publicKey: formatSpki(record.subjectPublicKeyInfo, format: keyFormat),
            // The raw key, as `publicKeyBytes` is for the other types here.
            publicKeyBytes: FlutterStandardTypedData(bytes: generated.publicKey),
            error: nil,
            code: .success,
            keyType: Self.keyType(for: parameterSet),
            isHybridMode: false,
            authenticationType: authenticationType,
            securityLevel: .secureEnclave
        )))
    }

    /// Walks a `SecKey` operation failure's `NSUnderlyingErrorKey` chain and
    /// classifies the first layer whose domain we recognise: `LAErrorDomain` via
    /// `mapLAError`, `NSOSStatusErrorDomain` (e.g. `errSecUserCanceled` / -128 when
    /// the user cancels Face ID / Touch ID) via `mapSecError`. Returns `.unknown`
    /// only if no layer is recognised. A nested button press takes precedence.
    func classifyKeyError(_ nsError: NSError?) -> BiometricError {
        var current: NSError? = nsError
        var first: BiometricError = .unknown
        while let err = current {
            let mapped: BiometricError
            switch err.domain {
            case LAErrorDomain:
                mapped = mapLAError(err)
            case NSOSStatusErrorDomain:
                mapped = mapSecError(OSStatus(err.code))
            default:
                mapped = .unknown
            }
            // Security can wrap a button press in a generic cancellation.
            if mapped == .userFallback { return mapped }
            if first == .unknown { first = mapped }
            current = err.userInfo[NSUnderlyingErrorKey] as? NSError
        }
        return first
    }

    /// Renders a `SecKey` failure as a self-diagnosing string in DEBUG builds.
    /// Release builds return a generic message to avoid exposing internal
    /// framework domains and error codes.
    private func describeSigningError(_ nsError: NSError?) -> String {
        #if DEBUG
        guard let nsError = nsError else { return "Unknown" }
        var chain: [String] = []
        var current: NSError? = nsError
        while let err = current {
            chain.append("\(err.domain):\(err.code)")
            current = err.userInfo[NSUnderlyingErrorKey] as? NSError
        }
        return "\(nsError.localizedDescription) [\(chain.joined(separator: " -> "))]"
        #else
        return "Operation failed"
        #endif
    }

    private func performRsaSigning(keyAlias: String?, dataToSign: Data, prompt: String, buttons: PromptButtons, signatureFormat: SignatureFormat, keyFormat: KeyFormat, authenticationType: AuthenticationType, completion: @escaping (Result<SignatureResult, Error>) -> Void) {
        let keyResult = unwrapRsaKey(keyAlias: keyAlias, prompt: prompt, buttons: buttons)
        guard let rsaPrivateKey = keyResult.key else {
             let failure = refineFailure(buttons.outcome(keyResult.error), "Failed to access/unwrap RSA key", keyAlias: keyAlias)
             completion(.success(SignatureResult(signature: nil, signatureBytes: nil, publicKey: nil, error: failure.message, code: failure.code)))
             return
        }

        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(rsaPrivateKey, .rsaSignatureMessagePKCS1v15SHA256, dataToSign as CFData, &error) as Data? else {
             let nsError = (error?.takeRetainedValue()).map { $0 as Error as NSError }
             let failure = refineFailure(buttons.outcome(classifyKeyError(nsError)), "Signing Error: \(describeSigningError(nsError))", keyAlias: keyAlias)
             completion(.success(SignatureResult(signature: nil, signatureBytes: nil, publicKey: nil, error: failure.message, code: failure.code)))
             return
        }

        guard let pub = SecKeyCopyPublicKey(rsaPrivateKey) else {
             completion(.success(SignatureResult(signature: nil, signatureBytes: nil, publicKey: nil, error: "Pub Key Error", code: .unknown)))
             return
        }

        completion(.success(SignatureResult(
            signature: formatSignature(signature, format: signatureFormat),
            signatureBytes: FlutterStandardTypedData(bytes: signature),
            publicKey: formatKey(pub, format: keyFormat),
            error: nil,
            code: .success,
            keyType: Self.rsaKeyType(bits: SecKeyGetBlockSize(rsaPrivateKey) * 8),
            authenticationType: authenticationType
        )))
    }

    private func performMlDsaSigning(record: MLDSAKeyRecord, keyAlias: String?, dataToSign: Data, prompt: String, buttons: PromptButtons, signatureFormat: SignatureFormat, keyFormat: KeyFormat, authenticationType: AuthenticationType, completion: @escaping (Result<SignatureResult, Error>) -> Void) {
        // The Secure Enclave authenticates through this context when the
        // key's access control asks for it, as it does for the EC key.
        let context = LAContext()
        context.localizedReason = prompt
        buttons.apply(to: context)

        let signature: Data
        do {
            signature = try MLDSAEngine.sign(record.parameterSet, keyBlob: record.keyBlob, message: dataToSign, context: context)
        } catch let unavailable as MLDSAUnavailableError {
            completion(.success(SignatureResult(signature: nil, signatureBytes: nil, publicKey: nil, error: "\(unavailable)", code: .notSupported)))
            return
        } catch {
            let nsError = error as NSError
            let failure = refineFailure(buttons.outcome(classifyKeyError(nsError)), "Signing Error: \(describeSigningError(nsError))", keyAlias: keyAlias)
            completion(.success(SignatureResult(signature: nil, signatureBytes: nil, publicKey: nil, error: failure.message, code: failure.code)))
            return
        }

        completion(.success(SignatureResult(
            signature: formatSignature(signature, format: signatureFormat),
            signatureBytes: FlutterStandardTypedData(bytes: signature),
            publicKey: formatSpki(record.subjectPublicKeyInfo, format: keyFormat),
            error: nil,
            code: .success,
            keyType: Self.keyType(for: record.parameterSet),
            authenticationType: authenticationType
        )))
    }

    private func performEcSigning(keyAlias: String?, dataToSign: Data, prompt: String, buttons: PromptButtons, signatureFormat: SignatureFormat, keyFormat: KeyFormat, authenticationType: AuthenticationType, completion: @escaping (Result<SignatureResult, Error>) -> Void) {
        let keyResult = getEcPrivateKey(keyAlias: keyAlias, prompt: prompt, buttons: buttons)
        guard let ecKey = keyResult.key else {
             let failure = refineFailure(buttons.outcome(keyResult.error), "EC Key not found or auth failed", keyAlias: keyAlias)
             completion(.success(SignatureResult(signature: nil, signatureBytes: nil, publicKey: nil, error: failure.message, code: failure.code)))
             return
        }

        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(ecKey, .ecdsaSignatureMessageX962SHA256, dataToSign as CFData, &error) as Data? else {
              let nsError = (error?.takeRetainedValue()).map { $0 as Error as NSError }
              let failure = refineFailure(buttons.outcome(classifyKeyError(nsError)), "Signing Error: \(describeSigningError(nsError))", keyAlias: keyAlias)
              completion(.success(SignatureResult(signature: nil, signatureBytes: nil, publicKey: nil, error: failure.message, code: failure.code)))
              return
        }
         guard let pub = SecKeyCopyPublicKey(ecKey) else {
              completion(.success(SignatureResult(signature: nil, signatureBytes: nil, publicKey: nil, error: "Pub Key Error", code: .unknown)))
             return
        }

        completion(.success(SignatureResult(
            signature: formatSignature(signature, format: signatureFormat),
            signatureBytes: FlutterStandardTypedData(bytes: signature),
            publicKey: formatKey(pub, format: keyFormat),
            error: nil,
            code: .success,
            keyType: .ecdsaP256,
            authenticationType: authenticationType
        )))
    }

    private func performRsaDecryption(keyAlias: String?, ciphertext: Data, prompt: String, buttons: PromptButtons, authenticationType: AuthenticationType, allowLegacyRsaPkcs1: Bool, asText: Bool, completion: @escaping (Result<DecryptResult, Error>) -> Void) {
        let keyResult = unwrapRsaKey(keyAlias: keyAlias, prompt: prompt, buttons: buttons)
        guard let rsaPrivateKey = keyResult.key else {
               let failure = refineFailure(buttons.outcome(keyResult.error), "Failed to access/unwrap RSA key", keyAlias: keyAlias)
               completion(.success(DecryptResult(decryptedData: nil, error: failure.message, code: failure.code)))
               return
        }

        var decryptedData = Data()
        defer { SecureMemory.zero(&decryptedData) }
        var oaepError: Unmanaged<CFError>?
        if let oaepResult = SecKeyCreateDecryptedData(rsaPrivateKey, .rsaEncryptionOAEPSHA256, ciphertext as CFData, &oaepError) as Data? {
            guard AppleKeyPolicy.pinOaep(
                hasPadding: { try KeyMetadata.rsaPadding.exists(keyAlias) },
                save: { RsaPaddingSetting.saveOaepOnly(keyAlias) }
            ) else {
                completion(.success(DecryptResult(error: "RSA padding policy unavailable", code: .notAvailable)))
                return
            }
            decryptedData = SecureMemory.ownedCopy(of: oaepResult)
        } else {
            let oaepNsError = (oaepError?.takeRetainedValue()).map { $0 as Error as NSError }
            let oaepCode = buttons.outcome(classifyKeyError(oaepNsError))
            let refined = refineFailure(oaepCode, "Decryption failed", keyAlias: keyAlias)
            // Never fall through to PKCS#1 v1.5 if OAEP failed due to user
            // cancellation, auth failure, lockout, key invalidation, or
            // availability errors.
            guard refined.code == .unknown else {
                completion(.success(DecryptResult(decryptedData: nil, error: refined.message, code: refined.code)))
                return
            }
            guard mayHoldPkcs1Ciphertext(keyAlias, allowLegacyRsaPkcs1: allowLegacyRsaPkcs1),
                  let pkcs1Result = Self.decryptPkcs1v15(rsaPrivateKey, ciphertext) else {
                completion(.success(DecryptResult(decryptedData: nil, error: "Decryption failed", code: .unknown)))
                return
            }
            decryptedData = pkcs1Result
        }

        guard let result = Self.decryptedResult(decryptedData, asText: asText, authenticationType: authenticationType) else {
            completion(.success(DecryptResult(decryptedData: nil, error: "Decryption failed", code: .unknown)))
            return
        }

        completion(.success(result))
    }

    private func performEcDecryption(keyAlias: String?, ciphertext: Data, prompt: String, buttons: PromptButtons, authenticationType: AuthenticationType, asText: Bool, completion: @escaping (Result<DecryptResult, Error>) -> Void) {
         let keyResult = getEcPrivateKey(keyAlias: keyAlias, prompt: prompt, buttons: buttons)
         guard let ecKey = keyResult.key else {
               let failure = refineFailure(buttons.outcome(keyResult.error), "EC Key not found or auth failed", keyAlias: keyAlias)
               completion(.success(DecryptResult(decryptedData: nil, error: failure.message, code: failure.code)))
               return
        }

        // Fetching the key reference doesn't prompt; decrypting does. Reject
        // input that can't be an ECIES payload before that, as Android does:
        // a 65-byte uncompressed ephemeral public key, then at least the tag.
        guard ciphertext.count >= Self.eciesMinimumPayloadSize, ciphertext.first == 0x04 else {
             completion(.success(DecryptResult(decryptedData: nil, error: "Invalid payload", code: .invalidInput)))
             return
        }

        var error: Unmanaged<CFError>?
        guard let rawDecrypted = SecKeyCreateDecryptedData(ecKey, .eciesEncryptionStandardX963SHA256AESGCM, ciphertext as CFData, &error) as Data? else {
             let nsError = (error?.takeRetainedValue()).map { $0 as Error as NSError }
             #if DEBUG
             let msg = nsError?.localizedDescription ?? "Unknown"
             let message = "Decryption Error: \(msg)"
             #else
             let message = "Decryption Error"
             #endif
             let failure = refineFailure(buttons.outcome(classifyKeyError(nsError)), message, keyAlias: keyAlias)
             completion(.success(DecryptResult(decryptedData: nil, error: failure.message, code: failure.code)))
             return
        }
        var decrypted = SecureMemory.ownedCopy(of: rawDecrypted)
        defer { SecureMemory.zero(&decrypted) }
        guard let result = Self.decryptedResult(decrypted, asText: asText, authenticationType: authenticationType) else {
             completion(.success(DecryptResult(decryptedData: nil, error: "Decryption Error", code: .unknown)))
             return
        }
        completion(.success(result))
    }

    // MARK: - Helpers

    /// Whether the key under [keyAlias] was permanently invalidated by a
    /// biometric enrollment change, checked without showing any UI.
    ///
    /// A `.biometryCurrentSet` key stops working once the enrolled biometrics
    /// change, but the Secure Enclave and LocalAuthentication don't report that
    /// as such. At creation the plugin saves the enrollment snapshot
    /// (`evaluatedPolicyDomainState`); a different snapshot now means the key can
    /// never be used again. Only keys recorded as invalidatable qualify:
    /// `.biometryAny`, device-credential (`.userPresence`), non-interactive and
    /// pre-v8.1.0 keys are never invalidated. Lockout or an unreadable snapshot is
    /// not treated as invalidation — the operation reports those itself.
    private func isInvalidatedByEnrollmentChange(_ keyAlias: String?) -> Bool {
        guard InvalidationSetting.load(keyAlias) == true,
              DeviceCredentialsSetting.read(keyAlias) != true,
              RequireAuthenticationSetting.read(keyAlias) != false,
              let saved = DomainState.loadSaved(keyAlias) else {
            return false
        }
        let context = LAContext()
        var error: NSError?
        if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) {
            guard let current = context.evaluatedPolicyDomainState else { return false }
            return current != saved
        }
        // Removing every enrolled biometric also invalidates the key.
        return error.map { Int32($0.code) == kLAErrorBiometryNotEnrolled } ?? false
    }

    /// Whether ciphertext for the RSA key under [keyAlias] may be PKCS#1 v1.5.
    ///
    /// Before v11.0.0 the plugin decrypted RSA with PKCS#1 v1.5. Since then it
    /// decrypts RSA-OAEP, and servers encrypt with OAEP, as Android keys created
    /// since then require. So only a key created before that can have PKCS#1
    /// v1.5 ciphertext. Keys created from 13.1.0 record that they are
    /// OAEP-only; keys created from 11.1.0 carry the `DeviceCredentialsSetting`
    /// record written with every key since then. Any other key (created before
    /// 11.1.0, or migrated from v2.x) keeps the PKCS#1 v1.5 fallback, so its
    /// existing ciphertext still decrypts.
    private func mayHoldPkcs1Ciphertext(_ keyAlias: String?, allowLegacyRsaPkcs1: Bool = true) -> Bool {
        AppleKeyPolicy.mayHoldPkcs1Ciphertext(
            allowLegacyRsaPkcs1: allowLegacyRsaPkcs1,
            hasPadding: { try KeyMetadata.rsaPadding.exists(keyAlias) },
            hasCredentials: { try KeyMetadata.deviceCredentials.exists(keyAlias) },
            ambiguous: {
                guard keyAlias == nil || keyAlias == "default" else { return false }
                return try KeyMetadata.rsaPadding.isAmbiguous()
                    || KeyMetadata.deviceCredentials.isAmbiguous()
                    || KeyMetadata.requireAuthentication.isAmbiguous()
            },
            requiresAuthentication: {
                try AppleKeyPolicy.flag(KeyMetadata.requireAuthentication.read(keyAlias))
            },
            wrappedRequiresPasscode: {
                try wrappedRsaRequiresPasscode(keyAlias)
            })
    }

    private func wrappedRsaRequiresPasscode(_ keyAlias: String?) throws -> Bool {
        func readAttributes(dataProtection: Bool) throws -> [String: Any]? {
            var query = wrappedRsaQuery(keyAlias, dataProtection: dataProtection)
            let context = LAContext()
            context.interactionNotAllowed = true
            query[kSecUseAuthenticationContext as String] = context
            query[kSecReturnAttributes as String] = true
            query[kSecMatchLimit as String] = kSecMatchLimitOne
            var item: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &item)
            if status == errSecItemNotFound { return nil }
            guard status == errSecSuccess else {
                throw AppleKeychain.Failure(status: status)
            }
            guard let attrs = item as? [String: Any] else {
                throw AppleKeychain.Failure(status: errSecDecode)
            }
            return attrs
        }

        let attrs: [String: Any]?
        if Constants.useDataProtectionOnMac, let dpAttrs = try readAttributes(dataProtection: true) {
            attrs = dpAttrs
        } else {
            attrs = try readAttributes(dataProtection: false)
        }
        guard let attrs else {
            throw AppleKeychain.Failure(status: errSecItemNotFound)
        }
        if let accessible = attrs[kSecAttrAccessible as String] as? String {
            return accessible != (kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
        }
        return true
    }

    /// RSAES-PKCS1-v1_5 decryption with explicit rejection (RFC 8017 §7.2.2).
    ///
    /// Current iOS and macOS releases decrypt with `.rsaEncryptionPKCS1` using
    /// implicit rejection: invalid ciphertext yields a pseudorandom message
    /// instead of an error. That suits callers who only ever receive PKCS#1
    /// v1.5, but this fallback runs after OAEP failed, typically on OAEP
    /// ciphertext that was corrupted or tampered with, and implicit rejection
    /// turned it into "decrypted" garbage. So this decrypts with raw RSA and
    /// checks the encoding itself. An explicit check is a padding oracle in
    /// principle, but only keys created before 11.1.0 get here, and those all
    /// require the user to authenticate for every decryption.
    private static func decryptPkcs1v15(_ key: SecKey, _ ciphertext: Data) -> Data? {
        let k = SecKeyGetBlockSize(key)
        // Left-pad short input to the modulus length, as `.rsaEncryptionPKCS1`
        // accepts it: some encoders drop a ciphertext's leading zero octets.
        guard k >= 11, ciphertext.count <= k else { return nil }
        let block = Data(count: k - ciphertext.count) + ciphertext
        guard let rawEm = SecKeyCreateDecryptedData(key, .rsaEncryptionRaw, block as CFData, nil) as Data?,
              rawEm.count == k else { return nil }
        var em = SecureMemory.ownedCopy(of: rawEm)
        defer { SecureMemory.zero(&em) }
        var emBytes = [UInt8](em)
        defer { SecureMemory.zero(&emBytes) }
        return decodePkcs1v15EncryptionBlock(emBytes)
    }

    /// EME-PKCS1-v1_5 decoding: EM = 0x00 || 0x02 || PS || 0x00 || M, where PS
    /// is at least eight non-zero octets. Every octet is examined, so the time
    /// taken doesn't depend on where the encoding goes wrong.
    private static func decodePkcs1v15EncryptionBlock(_ em: [UInt8]) -> Data? {
        guard em.count >= 11 else { return nil }
        var separator = 0
        var searching = 1
        for i in 2..<em.count {
            let isZero = Int((UInt16(em[i]) &- 1) >> 15) // 1 if em[i] == 0, else 0
            let first = isZero & searching
            separator |= first * i
            searching &= first ^ 1
        }
        let valid = (Int(em[0]) | Int(em[1] ^ 0x02)) == 0 && separator >= 10
        return valid ? Data(em[(separator + 1)...]) : nil
    }

    /// An ECIES payload's minimum size: the 65-byte uncompressed ephemeral
    /// public key plus the 16-byte GCM tag.
    private static let eciesMinimumPayloadSize = 65 + 16

    /// Re-classifies a failed sign or decrypt as `.keyInvalidated` when the key
    /// turns out to be invalidated, e.g. by an enrollment change between the
    /// pre-flight check and the operation, whose error doesn't say so.
    private func refineFailure(_ code: BiometricError, _ message: String, keyAlias: String?) -> (code: BiometricError, message: String) {
        if (code == .unknown || code == .authenticationFailed) && isInvalidatedByEnrollmentChange(keyAlias) {
            return (.keyInvalidated, Self.keyInvalidatedMessage)
        }
        return (code, message)
    }

    /// The `authenticationType` to report for an operation performed with the key
    /// stored under [keyAlias].
    ///
    /// A key created with `requireAuthentication: false` has only
    /// `.privateKeyUsage` access control, so signing and decryption complete
    /// without any prompt. Reporting `.biometric` there — which
    /// `inferAuthenticationType` would do, since it assumes a key that forbids
    /// device credentials can only have been unlocked by biometry — would claim a
    /// user presence check that never happened. Report `.unknown` instead, which
    /// is what the Android implementation returns on its non-interactive paths.
    private func resolveAuthenticationType(keyAlias: String?) -> AuthenticationType {
        guard RequireAuthenticationSetting.read(keyAlias) == true else { return .unknown }
        return inferAuthenticationType(allowDeviceCredentials: DeviceCredentialsSetting.read(keyAlias))
    }

    /// Best-effort inference of which authentication method was used.
    ///
    /// iOS/macOS do not report the actual method after `LAContext.evaluatePolicy`
    /// succeeds, so this is a pre-auth heuristic:
    ///  - If device credentials were not allowed for this key, only biometric
    ///    auth could have succeeded → `.biometric`.
    ///  - If device credentials were allowed and no biometric hardware exists,
    ///    only passcode could have succeeded → `.credential`.
    ///  - If the stored flag could not be read (e.g. keychain write failed) → `.unknown`.
    ///  - Otherwise we cannot tell → `.unknown`.
    ///
    /// `allowDeviceCredentials` should come from `DeviceCredentialsSetting` for
    /// key-based operations (sign/decrypt), or from the caller's config for
    /// `simplePrompt` (which has no stored key).
    ///
    /// Callers signing or decrypting with a stored key should go through
    /// `resolveAuthenticationType(keyAlias:)` rather than calling this directly,
    /// so non-interactive keys are not reported as `.biometric`.
    private func inferAuthenticationType(allowDeviceCredentials: Bool?) -> AuthenticationType {
        guard let allowDeviceCredentials = allowDeviceCredentials else {
            return .unknown
        }
        if !allowDeviceCredentials {
            return .biometric
        }
        let context = LAContext()
        var error: NSError?
        let biometricsAvailable = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        if !biometricsAvailable {
            return .credential
        }
        return .unknown
    }

    private func ecQuery(_ keyAlias: String?) -> [String: Any] {
        [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Constants.ecKeyAlias(keyAlias),
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate
        ]
    }

    private func wrappedRsaQuery(_ keyAlias: String?, dataProtection: Bool) -> [String: Any] {
        let tag = Constants.biometricKeyAlias(keyAlias)
        var query = AppleKeychain.password(service: tag, account: tag)
        if dataProtection {
            query[kSecUseDataProtectionKeychain as String] = true
        }
        return query
    }

    private func separateLegacyMetadata(_ alias: String?) throws {
        guard alias == nil || alias == "default" else { return }
        let owner = try LegacyMetadataOwner(hasSigner: hasModernSigner)
        for item in KeyMetadata.allCases {
            try item.separateLegacyRecord(owner: owner)
        }
    }

    private func deleteExistingKeys(_ keyAlias: String?) -> Bool {
        let hasEntitlement = XWingSeedStore.hasEntitlement
        if !hasEntitlement {
            // Refuse deletion before touching any accessible components.
            do {
                if try MLDSAKeyStore.hasProtectionMarker(keyAlias) { return false }
                if try XWingKeyStore.load(keyAlias) != nil { return false }
            } catch {
                return false
            }
        }
        // Keep the public record and binding until the signer and the seed
        // have both been removed. A retry can recover any interrupted step.
        var rsaQueries = [wrappedRsaQuery(keyAlias, dataProtection: false)]
#if os(macOS)
        if hasEntitlement { rsaQueries.append(wrappedRsaQuery(keyAlias, dataProtection: true)) }
#endif
#if os(iOS)
        if keyAlias == nil { rsaQueries.append(legacyUnwrappedRsaKeyQuery()) }
#endif
        guard AppleKeychain.removeClassicalKeys(ec: ecQuery(keyAlias), rsa: rsaQueries),
              MLDSAKeyStore.delete(keyAlias),
              !hasEntitlement || XWingSeedStore.delete(keyAlias),
              XWingKeyStore.delete(keyAlias),
              !hasEntitlement || XWingBindingStore.delete(keyAlias),
              DomainState.deleteSaved(keyAlias),
              InvalidationSetting.delete(keyAlias) else { return false }
        return KeyMetadata.allCases.allSatisfy { $0.delete(keyAlias) }
    }

    /// Inventory by exact plugin tag or account. Include orphaned records
    /// so an app can discover and delete an interrupted pair without a prompt.
    private func keyAliases() throws -> Set<String?> {
        var aliases = Set(try MLDSAKeyStore.aliases())
        aliases.formUnion(try XWingKeyStore.aliases())
        if XWingSeedStore.hasEntitlement {
            aliases.formUnion(try XWingSeedStore.aliases())
            aliases.formUnion(try XWingBindingStore.aliases())
        }
#if os(iOS)
        if try hasLegacyUnwrappedRsaKeyForMigration() {
            aliases.insert(nil)
        }
#endif
        let keys = try AppleKeychain.attributes([
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate
        ], skippingProtected: true)
        func addTag(_ tag: String, prefix: String) {
            if tag == prefix { aliases.insert(nil) }
            if tag.hasPrefix(prefix + "_") { aliases.insert(String(tag.dropFirst(prefix.count + 1))) }
        }
        for key in keys {
            if let bytes = key[kSecAttrApplicationTag as String] as? Data,
               let tag = String(data: bytes, encoding: .utf8) {
                addTag(tag, prefix: Constants.ecKeyPrefix)
            }
        }
        var genericQueries: [[String: Any]] = [[kSecClass as String: kSecClassGenericPassword]]
        if Constants.useDataProtectionOnMac {
            genericQueries.append([
                kSecClass as String: kSecClassGenericPassword,
                kSecUseDataProtectionKeychain as String: true
            ])
        }
        for query in genericQueries {
            for item in try AppleKeychain.attributes(query, skippingProtected: true) {
                guard let name = item[kSecAttrService as String] as? String,
                      (item[kSecAttrAccount as String] as? String) == name else { continue }
                addTag(name, prefix: Constants.biometricKeyPrefix)
            }
        }
        return aliases
    }

    private func removeOrphanMetadata(dataProtection: Bool) throws -> Bool {
        var query: [String: Any] = [kSecClass as String: kSecClassGenericPassword]
        if dataProtection {
            query[kSecUseDataProtectionKeychain as String] = true
        }
        for item in try AppleKeychain.attributes(query, skippingProtected: true) {
            guard let name = item[kSecAttrService as String] as? String,
                  let account = item[kSecAttrAccount as String] as? String else { continue }
            let domain = name == DomainState.service &&
                (account == "biometric_domain_state_v1" || account.hasPrefix("biometric_domain_state_v1_"))
            let setting = name == account && (
                name == Constants.invalidationSettingPrefix ||
                name.hasPrefix(Constants.invalidationSettingPrefix + "_") ||
                KeyMetadata.allCases.contains { name.hasPrefix($0.prefix + ".") || name.hasPrefix($0.prefix + ":") }
            )
            #if os(macOS)
            let mldsaMarker = !dataProtection && name == MLDSAKeyStore.markerServiceName &&
                (account == "default" || account.hasPrefix("alias:"))
            #else
            let mldsaMarker = false
            #endif
            if domain || setting || mldsaMarker {
                var deleteQuery = AppleKeychain.password(service: name, account: account)
                if dataProtection {
                    deleteQuery[kSecUseDataProtectionKeychain as String] = true
                }
                if !AppleKeychain.remove(deleteQuery) {
                    return false
                }
            }
        }
        return true
    }

    private func removeOrphanMetadata() throws -> Bool {
        if Constants.useDataProtectionOnMac {
            guard try removeOrphanMetadata(dataProtection: true) else { return false }
        }
        return try removeOrphanMetadata(dataProtection: false)
    }

    private func hasRsaKey(_ keyAlias: String?) throws -> Bool {
        if Constants.useDataProtectionOnMac,
           try AppleKeychain.contains(wrappedRsaQuery(keyAlias, dataProtection: true)) {
            return true
        }
        return try AppleKeychain.contains(wrappedRsaQuery(keyAlias, dataProtection: false))
    }

    private func fetchWrappedRsaData(_ keyAlias: String?) -> (data: Data?, status: OSStatus) {
        func read(dataProtection: Bool) -> (Data?, OSStatus) {
            var query = wrappedRsaQuery(keyAlias, dataProtection: dataProtection)
            query[kSecReturnData as String] = true
            query[kSecMatchLimit as String] = kSecMatchLimitOne
            var item: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &item)
            if status == errSecSuccess {
                return (item as? Data, errSecSuccess)
            }
            return (nil, status)
        }
        if Constants.useDataProtectionOnMac {
            let dp = read(dataProtection: true)
            if dp.1 != errSecItemNotFound {
                return dp
            }
        }
        return read(dataProtection: false)
    }

    /// The key's stored credential policy takes precedence over the prompt settings.
    private func keyPromptButtons(keyAlias: String?, cancel: String?, fallback: String?, allowDeviceCredentials: Bool) -> PromptButtons {
        let requested = PromptButtons(cancel: cancel, fallback: fallback, allowDeviceCredentials: allowDeviceCredentials)
        guard requested.offersFallback else { return requested }
        return requested.forKey(usesDeviceCredentials: DeviceCredentialsSetting.read(keyAlias))
    }

    private func getEcPrivateKey(keyAlias: String?, prompt: String, buttons: PromptButtons) -> (key: SecKey?, error: BiometricError) {
        let tag = Constants.ecKeyAlias(keyAlias)
        let context = LAContext()
        context.localizedReason = prompt
        buttons.apply(to: context)

        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecReturnRef as String: true,
            kSecUseAuthenticationContext as String: context
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess {
            return ((item as! SecKey), .success)
        }
        return (nil, mapSecError(status))
    }

    private func unwrapRsaKey(keyAlias: String?, prompt: String, buttons: PromptButtons) -> (key: SecKey?, error: BiometricError) {
        // 1. Get Wrapped Data
        let (wrappedData, fetchStatus) = fetchWrappedRsaData(keyAlias)
        guard fetchStatus == errSecSuccess, let wrappedData else {
            return (nil, mapSecError(fetchStatus))
        }

        // 2. Get EC Key (Auth logic handled by Secure Enclave)
        let ecKeyResult = getEcPrivateKey(keyAlias: keyAlias, prompt: prompt, buttons: buttons)
        guard let ecKey = ecKeyResult.key else {
            return (nil, ecKeyResult.error)
        }

        // 3. Unwrap
        var error: Unmanaged<CFError>?
        guard let rawRsaData = SecKeyCreateDecryptedData(ecKey, .eciesEncryptionStandardX963SHA256AESGCM, wrappedData as CFData, &error) as Data? else {
            if let cfError = error?.takeRetainedValue() {
                let nsError = cfError as Error as NSError
                return (nil, classifyKeyError(nsError))
            }
            return (nil, .unknown)
        }
        var rsaData = SecureMemory.ownedCopy(of: rawRsaData)
        defer { SecureMemory.zero(&rsaData) }

        // 4. Restore Key
        // The key size comes from the key data itself (2048 or 3072 bits).
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate
        ]
        if let key = SecKeyCreateWithData(rsaData as CFData, attrs as CFDictionary, nil) {
            // Keys created before the RSA public key was persisted get it stored
            // on their first successful use, so `getKeyInfo` can report it.
            do {
                if try RsaPublicKeyStore.load(keyAlias) == nil, let pub = SecKeyCopyPublicKey(key) {
                    RsaPublicKeyStore.save(keyAlias, publicKey: pub)
                }
            } catch {
                // A failed metadata read leaves the optional backfill for the next use.
            }
            return (key, .success)
        }
        return (nil, .unknown)
    }

    private func formatKey(_ key: SecKey, format: KeyFormat) -> String {
        guard let data = subjectPublicKeyInfo(for: key) else { return "" }
        return formatSpki(data, format: format)
    }

    /// Formats a DER-encoded SubjectPublicKeyInfo.
    private func formatSpki(_ data: Data, format: KeyFormat) -> String {
        switch format {
        case .base64, .raw:
            return data.base64EncodedString()
        case .pem:
            let base64 = data.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
            return "-----BEGIN PUBLIC KEY-----\n\(base64)\n-----END PUBLIC KEY-----"
        case .hex:
             return data.map { String(format: "%02x", $0) }.joined()
        }
    }

    private func subjectPublicKeyInfo(for key: SecKey) -> Data? {
        var error: Unmanaged<CFError>?
        guard let rawData = SecKeyCopyExternalRepresentation(key, &error) as Data? else { return nil }

        guard let attributes = SecKeyCopyAttributes(key) as? [String: Any],
              let keyType = attributes[kSecAttrKeyType as String] as? String else { return rawData }

        if keyType == (kSecAttrKeyTypeRSA as String) {
            let algorithmHeader: [UInt8] = [
                0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00
            ]

            var bitString = Data()
            bitString.append(0x00)
            bitString.append(rawData)
            let bitStringEncoded = encodeASN1Content(tag: 0x03, content: bitString)

            var sequenceContent = Data(algorithmHeader)
            sequenceContent.append(bitStringEncoded)

            return encodeASN1Content(tag: 0x30, content: sequenceContent)

        } else if keyType == (kSecAttrKeyTypeECSECPrimeRandom as String) {
            let algorithmHeader: [UInt8] = [
                0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07
            ]

            var bitString = Data()
            bitString.append(0x00)
            bitString.append(rawData)
            let bitStringEncoded = encodeASN1Content(tag: 0x03, content: bitString)

            var sequenceContent = Data(algorithmHeader)
            sequenceContent.append(bitStringEncoded)
            return encodeASN1Content(tag: 0x30, content: sequenceContent)
        }

        return rawData
    }

    private func encodeASN1Content(tag: UInt8, content: Data) -> Data {
        var data = Data()
        data.append(tag)
        let length = content.count

        if length < 128 {
            data.append(UInt8(length))
        } else if length < 256 {
            data.append(0x81)
            data.append(UInt8(length))
        } else if length < 65536 {
            data.append(0x82)
            data.append(UInt8(length >> 8))
            data.append(UInt8(length & 0xFF))
        } else {
             data.append(0x83)
             data.append(UInt8(length >> 16))
             data.append(UInt8((length >> 8) & 0xFF))
             data.append(UInt8(length & 0xFF))
        }

        data.append(content)
        return data
    }

    private func formatSignature(_ data: Data, format: SignatureFormat) -> String {
        switch format {
        case .base64, .raw:
            return data.base64EncodedString()
        case .hex:
             return data.map { String(format: "%02x", $0) }.joined()
        }
    }

    private func parsePayload(_ payload: String, format: PayloadFormat) -> Data? {
        switch format {
        case .base64, .raw:
            return decodeBase64(payload)
        case .hex:
            return Self.parseHex(payload)
        }
    }

    /// Decodes standard Base64, ignoring whitespace such as the line breaks of
    /// wrapped Base64. Any other character outside the alphabet makes it
    /// invalid: `.ignoreUnknownCharacters` would drop it and decode the rest, so
    /// "A!Q==" decoded as "AQ==".
    private func decodeBase64(_ payload: String) -> Data? {
        let compact = payload.components(separatedBy: CharacterSet(charactersIn: " \t\r\n")).joined()
        return Data(base64Encoded: compact)
    }

    /// Decode in one pass over ASCII pairs. Integer parsing also accepts
    /// signs, and indexing each pair from the start of a String is quadratic.
    static func parseHex(_ hex: String) -> Data? {
        func nibble(_ byte: UInt8) -> UInt8? {
            switch byte {
            case 0x30...0x39: return byte - 0x30
            case 0x41...0x46: return byte - 0x41 + 10
            case 0x61...0x66: return byte - 0x61 + 10
            default: return nil
            }
        }
        let count = hex.utf8.count
        guard count > 0, count.isMultiple(of: 2), count / 2 <= maxPayloadBytes else { return nil }
        var data = Data()
        data.reserveCapacity(count / 2)
        var bytes = hex.utf8.makeIterator()
        while let first = bytes.next() {
            guard let high = nibble(first), let second = bytes.next(), let low = nibble(second) else { return nil }
            data.append((high << 4) | low)
        }
        return data
    }
}

// MARK: - Decrypting to bytes

extension BiometricSignaturePlugin {
    func decryptBytes(
        payload: FlutterStandardTypedData,
        keyAlias: String?,
        config: DecryptConfig?,
        promptMessage: String?,
        completion: @escaping (Result<DecryptResult, Error>) -> Void
    ) {
        let ciphertext = payload.data
        guard !ciphertext.isEmpty else {
            completion(.success(DecryptResult(error: "Payload is required", code: .invalidInput)))
            return
        }
        guard ciphertext.count <= Self.maxPayloadBytes else {
            completion(.success(DecryptResult(error: "Payload exceeds maximum size of \(Self.maxPayloadBytes) bytes", code: .invalidInput)))
            return
        }
        decryptCiphertext(ciphertext, keyAlias: keyAlias, config: config, promptMessage: promptMessage, asText: false, completion: completion)
    }

    /// The result of a successful decryption: the plaintext as text for
    /// `decrypt`, or as the bytes themselves for `decryptBytes`. Nil when text
    /// was asked for and the plaintext isn't UTF-8.
    fileprivate static func decryptedResult(
        _ plaintext: Data,
        asText: Bool,
        authenticationType: AuthenticationType
    ) -> DecryptResult? {
        guard asText else {
            return DecryptResult(
                code: .success,
                authenticationType: authenticationType,
                decryptedBytes: FlutterStandardTypedData(bytes: plaintext)
            )
        }
        guard let text = String(data: plaintext, encoding: .utf8) else { return nil }
        return DecryptResult(decryptedData: text, code: .success, authenticationType: authenticationType)
    }
}

// MARK: - Decryption algorithms

extension BiometricSignaturePlugin {
    /// The maximum payload size accepted for signing and decryption (16 MiB).
    fileprivate static let maxPayloadBytes = 16 * 1024 * 1024

    /// The longest HPKE `info` value `decrypt` accepts (`DecryptConfig.info`).
    /// HPKE itself allows far more; this keeps a caller's mistake from being
    /// hashed megabyte by megabyte.
    fileprivate static let maxHpkeInfoBytes = 65535

    /// What `createKeys` reports when an X-Wing key is asked for and can't be
    /// created.
    fileprivate static let xWingUnsupportedMessage = "X-Wing decryption keys are not supported on this device"

    /// Whether X-Wing decryption keys can be created and used here: the
    /// signing key next to one needs the Secure Enclave, the seed needs the
    /// data protection keychain, and an engine has to pass its self-test.
    fileprivate static var isXWingSupported: Bool {
        SecureEnclave.isAvailable && XWingSeedStore.isUsable && XWingEngine.isAvailable
    }

    func supportedDecryptionAlgorithms(algorithmsToCheck: [DecryptionAlgorithm]?, completion: @escaping (Result<[DecryptionAlgorithm], Error>) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async {
            let algorithms = Self.unique(
                algorithmsToCheck ?? Self.allValues(DecryptionAlgorithm.init(rawValue:)))
            completion(.success(algorithms.filter { algorithm in
                switch algorithm {
                case .classical:
                    // The Secure Enclave P-256 key decrypts, or unwraps the
                    // RSA key that does.
                    return SecureEnclave.isAvailable
                case .xWing:
                    return Self.isXWingSupported
                }
            }))
        }
    }
}

// MARK: - X-Wing decryption keys

private extension XWingState {
    var failure: (message: String, code: BiometricError)? {
        switch self {
        case .absent, .ready:
            return nil
        case .incomplete:
            return ("The X-Wing key pair is incomplete or inconsistent", .keyInvalidated)
        case .unavailable:
            return ("The X-Wing key records are temporarily unavailable", .notAvailable)
        }
    }
}

extension BiometricSignaturePlugin {
    /// Include the encrypted signing material as well as the exported key.
    /// In RSA mode the EC key wraps the RSA private key, so bind both. All
    /// of this can be checked without authenticating or reading the seed.
    /// `spki` is nil only for an RSA key whose public copy is missing.
    private func signerIdentity(_ alias: String?) throws -> (identity: Data, spki: Data?)? {
        let ec = try AppleKeychain.keyReference(ecQuery(alias))
        let rsa: Data?
        if Constants.useDataProtectionOnMac,
           let dpRsa = try AppleKeychain.data(wrappedRsaQuery(alias, dataProtection: true)) {
            rsa = dpRsa
        } else {
            rsa = try AppleKeychain.data(wrappedRsaQuery(alias, dataProtection: false))
        }
        if let ml = try MLDSAKeyStore.record(alias) {
            guard ec == nil, rsa == nil else { return nil }
            return (ml.subjectPublicKeyInfo + Data(SHA256.hash(data: ml.keyBlob)), ml.subjectPublicKeyInfo)
        }
        guard let ec,
              let publicKey = SecKeyCopyPublicKey(ec),
              let ecSpki = subjectPublicKeyInfo(for: publicKey) else { return nil }
        if let rsa {
            // The wrapping key and the wrapped private key identify the RSA
            // key on their own. Its public copy is metadata that an upgrade
            // can set aside (see KeyMetadata); unwrapRsaKey restores it on the
            // next use, which a pair that depended on it could never reach.
            let spki = (try? RsaPublicKeyStore.load(alias)).flatMap { subjectPublicKeyInfo(for: $0) }
            return (ecSpki + Data(SHA256.hash(data: rsa)), spki)
        }
        return (ecSpki, ecSpki)
    }

    /// Only positive absence of *every* record allows classical decryption.
    /// Dev builds stored no binding. An intact legacy pair can still be
    /// opened and its seed must match the stored public key during HPKE.
    private func xWingState(_ alias: String?) -> XWingState {
        XWingState.inspect(
            alias: alias,
            readPublic: {
                guard let record = try XWingKeyStore.load(alias) else { return nil }
                return (record.publicKey, record.binding)
            },
            hasEntitlement: XWingSeedStore.hasEntitlement,
            readBinding: { try XWingBindingStore.load(alias) },
            hasSeed: { try XWingSeedStore.exists(alias) },
            signer: { try self.signerIdentity(alias)?.identity }
        )
    }

    private func commitXWingKey(
        _ alias: String?, seed: Data, publicKey: Data, protection: XWingSeedStore.Protection,
        created: KeyCreationResult, keyFormat: KeyFormat
    ) throws {
        guard let signer = try signerIdentity(alias), let spki = signer.spki,
              formatSpki(spki, format: keyFormat) == created.publicKey else {
            throw XWingError.storage("Signing key failed verification")
        }
        let binding = XWingBindingStore.binding(alias: alias, signer: signer.identity, publicKey: publicKey)
        let status = XWingSeedStore.save(seed, keyAlias: alias, protection: protection)
        guard status == errSecSuccess else { throw AppleKeychain.Failure(status: status) }
        try XWingKeyStore.save(publicKey, binding: binding, keyAlias: alias)
        try XWingBindingStore.commit(alias, value: binding)
        guard case .ready(let stored, nil) = xWingState(alias), stored == publicKey else {
            throw XWingError.storage("X-Wing key failed verification")
        }
    }

    private static func prepareXWingKey(
        seed: Data,
        requireAuthentication: Bool,
        useDeviceCredentials: Bool,
        biometryCurrentSet: Bool,
        unlockedDeviceRequired: Bool = false
    ) throws -> (publicKey: Data, protection: XWingSeedStore.Protection) {
        // As for the signing key: a key that needs the user needs a passcode
        // on the device; one that doesn't is usable after the first unlock (or
        // only while unlocked when `unlockedDeviceRequired` is requested).
        let secAccessible: CFString
        if requireAuthentication {
            secAccessible = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        } else if unlockedDeviceRequired {
            secAccessible = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        } else {
            secAccessible = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        }
        let protection: XWingSeedStore.Protection
        if requireAuthentication {
            let flags: SecAccessControlCreateFlags = useDeviceCredentials
                ? .userPresence
                : (biometryCurrentSet ? .biometryCurrentSet : .biometryAny)
            guard let accessControl = SecAccessControlCreateWithFlags(kCFAllocatorDefault, secAccessible, flags, nil) else {
                throw XWingError.storage("Failed to create access control")
            }
            protection = .accessControl(accessControl)
        } else {
            protection = .accessible(secAccessible)
        }

        return (try XWingEngine.publicKey(seed: seed), protection)
    }

    /// Opens an HPKE payload with the alias's X-Wing key.
    ///
    /// Everything that can be decided without the user is decided first: a
    /// payload too short to be one, and a key an enrollment change
    /// invalidated. The key operation queue keeps the blocking Keychain read
    /// and the biometric prompt off the main thread.
    fileprivate func performXWingDecryption(
        keyAlias: String?,
        publicKey: Data,
        upgrade: Data?,
        payload: Data,
        info: Data,
        prompt: String,
        cancelTitle: String?,
        asText: Bool,
        completion: @escaping (Result<DecryptResult, Error>) -> Void
    ) {
        guard payload.count >= XWingFormat.minimumPayloadLength else {
            completion(.success(DecryptResult(
                error: "Invalid X-Wing payload: too short (\(payload.count) bytes, at least \(XWingFormat.minimumPayloadLength))",
                code: .invalidInput
            )))
            return
        }
        if isInvalidatedByEnrollmentChange(keyAlias) {
            completion(.success(DecryptResult(error: Self.keyInvalidatedMessage, code: .keyInvalidated)))
            return
        }
        let authenticationType = resolveAuthenticationType(keyAlias: keyAlias)

        let context = LAContext()
        context.localizedReason = prompt
        // The Keychain read below only returns an OSStatus, which can't report a
        // fallback tap, so never show a custom fallback label. For known
        // biometric-only keys, hide the system fallback button as well.
        if DeviceCredentialsSetting.read(keyAlias) == false {
            context.localizedFallbackTitle = ""
        }
        Self.applyCancelTitle(cancelTitle, to: context)
        var plaintext = Data()
        defer { SecureMemory.zero(&plaintext) }
        do {
            plaintext = try XWingSeedStore.withSeed(keyAlias, context: context) { seed in
                try XWingEngine.open(seed: seed, expectedPublicKey: publicKey, payload: payload, info: info)
            }
        } catch let error as AppleKeychain.Failure {
            var code = mapSecError(error.status)
            #if DEBUG
            var message = "Failed to access the X-Wing key (\(error.status))"
            #else
            var message = "Failed to access the X-Wing key"
            #endif
            if (code == .keyNotFound || code == .unknown || code == .authenticationFailed)
                && isInvalidatedByEnrollmentChange(keyAlias) {
                code = .keyInvalidated
                message = Self.keyInvalidatedMessage
            }
            completion(.success(DecryptResult(error: message, code: code)))
            return
        } catch XWingError.payloadRejected {
            completion(.success(DecryptResult(error: "\(XWingError.payloadRejected)", code: .invalidInput)))
            return
        } catch XWingError.keyMismatch {
            completion(.success(DecryptResult(error: "\(XWingError.keyMismatch)", code: .keyInvalidated)))
            return
        } catch {
            #if DEBUG
            let message = "Decryption Error: \(error)"
            #else
            let message = "Decryption Error"
            #endif
            completion(.success(DecryptResult(error: message, code: .unknown)))
            return
        }

        // Bind a dev key to the current signer only after the seed and
        // ciphertext have been verified. A failed add can safely be retried
        // on the next successful open. Neither original item is modified.
        if let upgrade { try? XWingBindingStore.insert(keyAlias, value: upgrade) }

        guard let result = Self.decryptedResult(plaintext, asText: asText, authenticationType: authenticationType) else {
            completion(.success(DecryptResult(
                error: "The decrypted data is not valid UTF-8 text: use decryptBytes",
                code: .invalidInput
            )))
            return
        }
        completion(.success(result))
    }

    private func describingXWingKey(
        before completion: @escaping (Result<KeyInfo, Error>) -> Void,
        state: XWingState,
        keyFormat: KeyFormat,
        checkValidity: Bool
    ) -> (Result<KeyInfo, Error>) -> Void {
        guard case .ready(let publicKey, _) = state else { return completion }
        return { result in
            guard case .success(var info) = result else {
                completion(result)
                return
            }
            // A ready pair was verified without the signer's public copy. An
            // older RSA signer whose copy was set aside reports none until its
            // next signature restores it, like a classical key of that age.
            guard info.exists == true else {
                completion(.success(KeyInfo(exists: true, isValid: checkValidity ? false : nil,
                    isHybridMode: true, decryptionAlgorithm: .xWing)))
                return
            }
            info.isHybridMode = true
            info.decryptingPublicKey = self.formatSpki(
                XWingFormat.subjectPublicKeyInfo(rawPublicKey: publicKey), format: keyFormat)
            info.decryptionAlgorithm = .xWing
            completion(.success(info))
        }
    }
}

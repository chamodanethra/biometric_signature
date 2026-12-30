import 'package:pigeon/pigeon.dart';

@ConfigurePigeon(
  PigeonOptions(
    dartOut: 'lib/biometric_signature_platform_interface.pigeon.dart',
    dartOptions: DartOptions(),
    kotlinOut:
        'android/src/main/kotlin/com/visionflutter/biometric_signature/BiometricSignatureApi.kt',
    kotlinOptions: KotlinOptions(
      package: 'com.visionflutter.biometric_signature',
    ),
    swiftOut:
        'ios/biometric_signature/Sources/biometric_signature/BiometricSignatureApi.swift',
    swiftOptions: SwiftOptions(),
    cppSourceOut: 'windows/messages.g.cpp',
    cppHeaderOut: 'windows/messages.g.h',
    cppOptions: CppOptions(
      namespace: 'biometric_signature',
      headerIncludePath: 'messages.h',
    ),
  ),
)

/// The type of authentication that was used to complete an operation.
///
/// On Android, this is determined by the platform's `AuthenticationResult.getAuthenticationType()`.
/// On iOS/macOS, this is inferred: [biometric] if device credentials are not allowed,
/// [credential] if no biometric hardware is available, [unknown] otherwise.
/// On Windows, this is always [unknown] as Windows Hello handles auth internally.
enum AuthenticationType {
  /// The user authenticated using device credentials (PIN, pattern, or password).
  credential,

  /// The user authenticated using a biometric (fingerprint, face, iris).
  biometric,

  /// The authentication type could not be determined.
  unknown,
}

/// Types of biometric authentication supported by the device.
enum BiometricType {
  /// Face recognition (Face ID on iOS, face unlock on Android).
  face,

  /// Fingerprint recognition (Touch ID on iOS/macOS, fingerprint on Android).
  fingerprint,

  /// Iris scanner (Android only, rare on consumer devices).
  iris,

  /// Multiple biometric types are available on the device.
  multiple,

  /// No biometric hardware available or biometrics are disabled.
  unavailable,
}

/// Biometric authentication strength level.
///
/// Only Android distinguishes these. iOS/macOS only have strong biometrics
/// (Face ID, Touch ID, Optic ID), and Windows Hello always authenticates
/// strongly.
enum BiometricStrength {
  /// Class 3 biometrics only (e.g. fingerprint, or face recognition with depth
  /// sensing). Every prompt that unlocks a key requires this class.
  strong,

  /// Class 2 biometrics too (e.g. face unlock without depth sensing).
  ///
  /// **Only for `simplePrompt`, and the `biometricAuthAvailable` check before
  /// it. A Class 2 biometric can never unlock a key:** signing, decryption,
  /// and the prompt `createKeys` shows with `enforceBiometric` always need a
  /// strong biometric, or the device credential where allowed. A `weak` check
  /// that reports `canAuthenticate: true` therefore doesn't mean keys can be
  /// used; check with [strong] for that.
  weak,
}

/// Standardized error codes for the plugin.
enum BiometricError {
  /// The operation was successful.
  success,

  /// The user canceled the operation.
  userCanceled,

  /// Biometric authentication is not available on this device.
  notAvailable,

  /// No biometrics are enrolled.
  notEnrolled,

  /// The user is temporarily locked out due to too many failed attempts.
  lockedOut,

  /// The user is permanently locked out until they log in with a strong method.
  lockedOutPermanent,

  /// The requested key was not found.
  keyNotFound,

  /// The key has been invalidated (e.g. by new biometric enrollment).
  keyInvalidated,

  /// An unknown error occurred.
  unknown,

  /// The input payload was invalid (e.g. not valid Base64).
  invalidInput,

  /// A security update is required before biometrics can be used.
  securityUpdateRequired,

  /// Biometric authentication is not supported on this device/OS version.
  notSupported,

  /// The system canceled the operation (e.g., app went to background on iOS).
  /// Android usually reports backgrounding as [userCanceled].
  systemCanceled,

  /// Failed to show the biometric prompt (e.g., activity not available).
  promptError,

  /// A key with the specified alias already exists and failIfExists was set.
  keyAlreadyExists,

  /// The device does not have a screen lock (PIN, pattern, password, or
  /// passcode) configured.
  ///
  /// A screen lock is a prerequisite for biometric enrollment and for
  /// hardware-backed key storage on all platforms:
  /// - **iOS/macOS**: Maps from `kLAErrorPasscodeNotSet`. Can surface during
  ///   any operation that requires Secure Enclave access (key creation,
  ///   signing, decryption, and simple prompt).
  /// - **Android**: `createKeys` returns it, and keeps the existing key, when
  ///   the new key needs authentication and there is no screen lock. Prompts
  ///   map it from `ERROR_NO_DEVICE_CREDENTIAL` (cause code 14), which only
  ///   surfaces when `allowDeviceCredentials: true` is set; biometric-only
  ///   prompts report [notAvailable] or [notEnrolled] instead.
  /// - **Windows**: Not applicable — Windows Hello manages its own credential
  ///   requirements.
  ///
  /// Use [BiometricSignatureApi.isDeviceLockSet] as a proactive precondition
  /// check before attempting operations. This error is the reactive
  /// counterpart when the check is skipped or the user removes their screen
  /// lock between the check and the operation.
  ///
  /// **Migration from 11.0.x → 11.1.0**: On Android, `ERROR_NO_DEVICE_CREDENTIAL`
  /// (cause code 14) was previously mapped to [notAvailable]. Consumers that
  /// were pattern-matching on [notAvailable] to drive a "no screen lock" UX
  /// should migrate to [passcodeNotSet]. iOS/macOS mapping of
  /// `kLAErrorPasscodeNotSet` changed in the same release.
  passcodeNotSet,

  /// Authentication was attempted but did not succeed (e.g. an unrecognised
  /// biometric, or the platform could not process the sample). The key is
  /// intact — retrying usually works.
  authenticationFailed,

  /// The prompt could not be shown because UI is not currently allowed
  /// (e.g. the app is backgrounded). Works again once the app is foreground.
  notInteractive,

  /// The user tapped the fallback button. Only returned when
  /// `fallbackButtonText` is in effect. Cancel buttons return [userCanceled].
  userFallback,
}

/// Where a key's private material is stored and used.
///
/// Reported for the signing key in [KeyInfo.securityLevel] and
/// [KeyCreationResult.securityLevel]. Those fields are null when the platform
/// can't tell: on Windows, Windows Hello doesn't say whether the TPM holds
/// the key.
///
/// More values may be added in minor releases, so avoid exhaustive switches
/// over this enum.
enum KeySecurityLevel {
  /// [Android] A StrongBox secure element, a separate chip with its own CPU
  /// and storage (Android 9+ on devices that have one).
  strongBox,

  /// [Android] The Trusted Execution Environment of the main processor.
  trustedEnvironment,

  /// [iOS/macOS] The Secure Enclave. P-256 and ML-DSA keys; RSA keys report
  /// [software].
  secureEnclave,

  /// [Android] Secure hardware that can't be told apart further.
  ///
  /// Android 9–11 (API 28–30) don't report whether a key is in StrongBox or
  /// the TEE, so keys on devices that have StrongBox report this there.
  /// Newer Android versions report it for secure hardware that is neither.
  secureHardware,

  /// The private key is used outside secure hardware.
  ///
  /// - **Android**: the keystore has no secure hardware (e.g. some
  ///   emulators).
  /// - **iOS/macOS**: RSA keys. The Secure Enclave can't hold RSA keys, so
  ///   the RSA private key is stored encrypted by a Secure Enclave EC key,
  ///   which needs user authentication to unwrap it, but signing and
  ///   decryption run in app memory.
  software,
}

class BiometricAvailability {
  bool? canAuthenticate;
  bool? hasEnrolledBiometrics;

  /// On Android, the plugin estimates which types the prompt can use at the
  /// requested strength. Use [canAuthenticate] to check availability.
  List<BiometricType?>? availableBiometrics;
  String? reason;

  /// [Android] Face, fingerprint and iris hardware reported by the system,
  /// regardless of enrollment, requested strength or [canAuthenticate].
  /// This can include sensors that only unlock the device. An empty list
  /// means Android reports none of these features. Other platforms return null.
  List<BiometricType>? biometricHardware;
}

class KeyCreationResult {
  String? publicKey;
  Uint8List? publicKeyBytes;
  String? error;
  BiometricError? code;

  /// The type of the new signing key: the first entry of
  /// [CreateKeysConfig.keyTypes] that could be created.
  KeyType? keyType;

  /// The public key of a separate decryption key, if one was created. See
  /// [KeyInfo.decryptingPublicKey].
  String? decryptingPublicKey;

  /// What the new key decrypts with, or null if it can't decrypt. See
  /// [KeyInfo.decryptionAlgorithm].
  DecryptionAlgorithm? decryptionAlgorithm;
  bool? isHybridMode;

  /// The type of authentication used to complete this operation.
  ///
  /// Inferred on Apple platforms (iOS/macOS), authoritative on Android.
  /// See [AuthenticationType] for how inference is performed when the
  /// platform does not report the method directly.
  AuthenticationType? authenticationType;

  /// [Android] DER-encoded X.509 key attestation certificate chain of the new
  /// signing key, leaf (the attestation certificate) first, root last.
  ///
  /// Set only when [CreateKeysConfig.attestationChallenge] was provided and
  /// key creation succeeded; null otherwise and on all other platforms. The
  /// plugin does not parse or verify the chain — send it to your server.
  List<Uint8List>? attestationCertificateChain;

  /// Why the key could not be attested although
  /// [CreateKeysConfig.attestationChallenge] was provided.
  ///
  /// [BiometricError.notSupported] when the device or platform cannot attest
  /// keys, [BiometricError.notAvailable] when the keystore reported a
  /// transient failure. Set in two cases:
  /// - [CreateKeysConfig.attestationMode] allowed falling back, and an
  ///   unattested key was created.
  /// - Key creation failed because of it. [code] then has the same value.
  ///
  /// Null when the key is attested, when no challenge was provided, for
  /// [AttestationMode.disabled], and when creation failed for another reason.
  /// If [code] is [BiometricError.notAvailable] and this is null, biometrics or
  /// the key store are unavailable and attestation is not the problem.
  BiometricError? attestationErrorCode;

  /// Human-readable detail for [attestationErrorCode].
  String? attestationError;

  /// Where the new signing key is stored and used. See [KeySecurityLevel].
  ///
  /// Null on Windows, and on Android if the key's metadata can't be read.
  /// The same value [KeyInfo.securityLevel] reports for the key later.
  KeySecurityLevel? securityLevel;
}

class SignatureResult {
  String? signature;
  Uint8List? signatureBytes;
  String? publicKey;
  String? error;
  BiometricError? code;

  /// The type of the key that signed, which says how to verify the
  /// signature. See [KeyType].
  KeyType? keyType;

  /// The type of authentication used to complete this operation.
  ///
  /// Inferred on Apple platforms (iOS/macOS), authoritative on Android.
  /// See [AuthenticationType] for how inference is performed when the
  /// platform does not report the method directly.
  AuthenticationType? authenticationType;
}

class DecryptResult {
  /// The plaintext as text. Set by `decrypt`, null from `decryptBytes`.
  String? decryptedData;
  String? error;
  BiometricError? code;

  /// The type of authentication used to complete this operation.
  ///
  /// Inferred on Apple platforms (iOS/macOS), authoritative on Android.
  /// See [AuthenticationType] for how inference is performed when the
  /// platform does not report the method directly.
  AuthenticationType? authenticationType;

  /// The plaintext as bytes. Set by `decryptBytes`, null from `decrypt`.
  Uint8List? decryptedBytes;
}

/// Detailed information about existing biometric keys.
class KeyInfo {
  /// Whether any biometric key exists on the device.
  bool? exists;

  /// A local check of key validity when `checkValidity: true` is passed.
  /// An incomplete X-Wing alias remains occupied, reports false here and
  /// withholds public keys. A true result cannot guarantee decryption.
  bool? isValid;

  /// The type of the signing key: its algorithm and size in one value.
  ///
  /// Null when no key exists, and for a key this plugin version can't name
  /// (it only creates the types of [KeyType]).
  KeyType? keyType;

  /// Whether the key is in hybrid mode (separate signing and decryption keys).
  bool? isHybridMode;

  /// Signing key public key (formatted according to the requested format).
  String? publicKey;

  /// Decryption key public key for hybrid mode, formatted like [publicKey]:
  /// the P-256 ECIES key of Android's hybrid mode, or an X-Wing key.
  /// [decryptionAlgorithm] says which.
  ///
  /// For an X-Wing key this is a SubjectPublicKeyInfo with the algorithm OID
  /// 1.3.6.1.4.1.62253.25722 and no parameters. Validate the complete
  /// encoding before extracting the 1216-byte key. Null for a damaged pair.
  String? decryptingPublicKey;

  /// The decryption algorithm of the alias, or null for a signing-only key.
  /// An incomplete X-Wing pair retains this designation to prevent fallback.
  ///
  /// - [DecryptionAlgorithm.xWing]: HPKE to the X-Wing key in
  ///   [decryptingPublicKey].
  /// - [DecryptionAlgorithm.classical]: RSA-OAEP to [publicKey] for an RSA
  ///   key. For a P-256 key, ECIES to [decryptingPublicKey] on Android
  ///   (hybrid mode) and to [publicKey] on iOS and macOS.
  ///
  /// On iOS and macOS every RSA and P-256 key without an X-Wing key reports
  /// [DecryptionAlgorithm.classical], because those keys can always decrypt.
  /// On Android a key reports it only if it was created to decrypt. Always
  /// null on Windows.
  DecryptionAlgorithm? decryptionAlgorithm;

  /// [Android] DER-encoded X.509 key attestation certificate chain of the
  /// signing key, leaf first.
  ///
  /// Present only for keys created with [CreateKeysConfig.attestationChallenge]
  /// (the leaf carries the key attestation extension, OID
  /// 1.3.6.1.4.1.11129.2.1.17). Null for unattested keys and on all other
  /// platforms.
  List<Uint8List>? attestationCertificateChain;

  /// Where the signing key is stored and used. See [KeySecurityLevel].
  ///
  /// In hybrid mode the separate software key uses Android Keystore or
  /// Apple Keychain protection at rest. This field gives no assurance about
  /// that protection. Null on Windows and when Android metadata is unreadable.
  KeySecurityLevel? securityLevel;

  /// Whether signing and decryption require user authentication.
  ///
  /// `false` for keys created with [CreateKeysConfig.requireAuthentication]
  /// set to `false`. Always `true` on Windows.
  bool? requiresAuthentication;

  /// Whether the key is bound to biometric enrollment. Accepting device
  /// credentials on Android API 30+ or Apple allows the key to survive
  /// enrollment changes.
  ///
  /// Null when [requiresAuthentication] is `false`, on Windows, and on
  /// iOS/macOS for keys whose setting wasn't recorded.
  bool? invalidatedByBiometricEnrollment;

  /// Whether the device PIN, pattern, password or passcode can unlock the
  /// key, besides a biometric.
  ///
  /// This is the key's effective setting, which can differ from
  /// [CreateKeysConfig.useDeviceCredentials]: Android 10 (API 29) and older
  /// can't bind a key to both, so the option is ignored there and this is
  /// `false`.
  ///
  /// Null when [requiresAuthentication] is `false`, on Windows, and on
  /// iOS/macOS for keys created before version 11.1.0, which didn't record
  /// the setting.
  bool? allowsDeviceCredentials;

  /// Whether the platform can confirm the key requires an unlocked device.
  /// Null when the setting is unknown.
  bool? unlockedDeviceRequired;
}

/// The type of a signing key: its algorithm and size in one value.
///
/// [CreateKeysConfig.keyTypes] lists the types `createKeys` may create, in
/// order of preference, and [KeyInfo.keyType], [KeyCreationResult.keyType]
/// and [SignatureResult.keyType] report the type of an existing key.
///
/// Not every platform or device can create every type; `supportedKeyTypes`
/// says which ones this device can.
///
/// More types may be added in minor releases, so avoid exhaustive switches
/// over this enum.
enum KeyType {
  /// RSA-2048, signing with RSASSA-PKCS1-v1_5 and SHA-256.
  ///
  /// - **Android**: in the keystore (TEE or StrongBox).
  /// - **iOS/macOS**: a software key stored encrypted by a Secure Enclave
  ///   key.
  /// - **Windows**: Windows Hello. The only type Windows supports.
  rsa2048,

  /// ECDSA P-256 with SHA-256, hardware-backed on Android, iOS and macOS.
  ///
  /// - **Windows**: not supported.
  ecdsaP256,

  /// RSA-3072, signing with RSASSA-PKCS1-v1_5 and SHA-256.
  ///
  /// - **Android**: generated in the TEE. StrongBox only supports RSA-2048,
  ///   so this type never uses it.
  /// - **iOS/macOS**: like [rsa2048], with a larger key.
  /// - **Windows**: not supported.
  rsa3072,

  /// ECDSA P-384 with SHA-384.
  ///
  /// - **Android**: generated in the TEE. StrongBox only supports P-256, so
  ///   this type never uses it.
  /// - **iOS/macOS**: not supported, the Secure Enclave only holds P-256 keys.
  /// - **Windows**: not supported.
  ecdsaP384,

  /// ML-DSA-65 (FIPS 204), a post-quantum signature algorithm. Signs with the
  /// pure variant and an empty context string.
  ///
  /// - **Android**: Android 17+ on devices whose TEE runs KeyMint 5 or later.
  /// - **iOS/macOS**: iOS 26+ / macOS 26+, in the Secure Enclave.
  /// - **Windows**: not supported.
  ///
  /// ML-DSA keys only sign. An alias with one decrypts only through an
  /// X-Wing key beside it ([DecryptionAlgorithm.xWing]).
  mlDsa65,

  /// ML-DSA-87 (FIPS 204), the higher-security parameter set. Same platform
  /// support and limits as [mlDsa65].
  mlDsa87,
}

/// How `createKeys` treats [CreateKeysConfig.attestationChallenge] when the
/// key cannot be attested.
///
/// Every mode fails with [BiometricError.invalidInput] for an empty or
/// over-long challenge, except [disabled], which ignores the challenge. When a
/// mode falls back, the key is created without attestation in the same call
/// (no second prompt), and [KeyCreationResult.attestationErrorCode] says why.
///
/// Falling back only changes what the client returns: your server must still
/// decide whether an unattested key is acceptable.
///
/// More modes may be added in minor releases, so avoid exhaustive switches
/// over this enum.
enum AttestationMode {
  /// Fail whenever a challenge is provided and the key cannot be attested.
  /// The default.
  enforceOnChallenge,

  /// Fall back to an unattested key when the device or platform cannot
  /// attest keys ([BiometricError.notSupported]), but fail on transient
  /// keystore failures ([BiometricError.notAvailable]).
  ///
  /// Transient failures are only detected on Android 13+. Android 7–12 report
  /// every attestation failure as unsupported, so this mode falls back there.
  enforceOnChallengeIfSupported,

  /// Fall back to an unattested key on any attestation failure, transient
  /// ones included.
  preferred,

  /// Ignore the challenge and create an unattested key, e.g. to switch
  /// attestation off remotely without changing call sites.
  disabled,
}

/// An algorithm a key created by `createKeys` can decrypt with.
///
/// [CreateKeysConfig.decryptionAlgorithms] lists the ones wanted, in order
/// of preference, and [KeyInfo.decryptionAlgorithm] and
/// [KeyCreationResult.decryptionAlgorithm] report what a key decrypts with.
/// `supportedDecryptionAlgorithms` says which ones this device supports.
///
/// More algorithms may be added in minor releases, so avoid exhaustive
/// switches over this enum.
enum DecryptionAlgorithm {
  /// The signing key's own algorithm: RSA-OAEP for RSA keys and ECIES for
  /// P-256 keys. P-384 and ML-DSA keys can't decrypt this way.
  ///
  /// Both rest on problems a large quantum computer would solve, so a
  /// ciphertext recorded today could be decrypted once one exists.
  classical,

  /// X-Wing: ML-KEM-768 (FIPS 203) and X25519 combined, used through HPKE
  /// (RFC 9180). A ciphertext stays confidential as long as either of the two
  /// holds, so data sent today is also protected against a future quantum
  /// computer.
  ///
  /// The decryption key is a second key next to the signing key, whatever
  /// its [KeyType] is: [KeyInfo.isHybridMode] is true,
  /// [KeyInfo.decryptionAlgorithm] is [xWing], and
  /// [KeyInfo.decryptingPublicKey] is the key senders encrypt to. The signing
  /// key of such an alias doesn't decrypt.
  ///
  /// Senders use HPKE in base mode with the X-Wing KEM (`0x647a`),
  /// HKDF-SHA256 (`0x0001`) and AES-256-GCM (`0x0002`), and send the
  /// encapsulated key (1120 bytes) followed by the ciphertext. See
  /// [DecryptConfig.info] for HPKE's `info` value.
  ///
  /// This software key uses a 32-byte seed. At rest it uses a decrypt-only
  /// AES-256 key imported into Android Keystore or a Data Protection
  /// Keychain item on Apple, with the requested authentication policy.
  /// The seed enters app memory at creation and decryption. Clearing buffers
  /// is best effort. [KeyInfo.securityLevel] describes only the signing key.
  ///
  /// - **Android** requires the opt-in native library.
  /// - **iOS/macOS** requires a Secure Enclave and Data Protection Keychain.
  ///   CryptoKit provides X-Wing on OS 26+ with Xcode 26+. Older systems
  ///   need the opt-in portable provider.
  /// - **Windows**: not supported.
  xWing,
}

/// Configuration for key creation (all platforms).
///
/// Fields are documented with which platform(s) they apply to.
/// Windows ignores most fields as it only supports RSA with mandatory
/// Windows Hello authentication.
class CreateKeysConfig {
  // === Cross-platform options (availability varies by platform) ===

  /// The key types `createKeys` may create, in order of preference.
  /// Defaults to `[KeyType.rsa2048]`.
  ///
  /// The plugin creates the first type in the list that the device supports
  /// and that can decrypt with one of [decryptionAlgorithms], when any are
  /// asked for. [KeyCreationResult.keyType] says which one it was. For
  /// example, `[KeyType.mlDsa65, KeyType.ecdsaP256]` creates an ML-DSA-65
  /// key where the device has them and a P-256 key everywhere else.
  ///
  /// If no entry can be created, `createKeys` fails with
  /// [BiometricError.notSupported] before any prompt and leaves an existing
  /// key for the alias in place. It never creates a type that isn't in the
  /// list: Windows, which only has RSA-2048, needs [KeyType.rsa2048] in it.
  /// An empty list is [BiometricError.invalidInput].
  List<KeyType>? keyTypes;

  /// [Android/iOS/macOS] Whether to require biometric authentication
  /// during key creation. Windows always authenticates via Windows Hello.
  ///
  /// On Android, a [KeyType.ecdsaP256] key created with
  /// [DecryptionAlgorithm.classical] prompts either way, unless
  /// [requireAuthentication] is `false`. The prompt always comes before an
  /// existing key is replaced, so declining it leaves that key in place.
  bool? enforceBiometric;

  /// Bind biometric-only keys to the enrolled set. Defaults to `true`.
  /// Re-register after invalidation. Ignored on Windows, for keys without
  /// authentication and when the key accepts device credentials.
  ///
  /// - Android invalidates on new enrollment or removal of all biometrics.
  ///   Device credential fallback for these keys requires API 30+.
  /// - Apple uses `.biometryCurrentSet` when enabled and `.biometryAny`
  ///   otherwise. Allowing the passcode selects `.userPresence`. A
  ///   `.biometryCurrentSet` key can only be created while biometrics are
  ///   available. Otherwise `createKeys` returns the cause, such as
  ///   [BiometricError.lockedOut], and keeps the existing key.
  bool? setInvalidatedByBiometricEnrollment;

  /// [Android/iOS/macOS] Whether to allow device credentials (PIN/pattern/passcode)
  /// as fallback for biometric authentication. Not supported on Windows.
  bool? useDeviceCredentials;

  /// [Android/iOS/macOS] The algorithms the key should decrypt with, in
  /// order of preference. Null or empty (the default) asks for a key that
  /// signs.
  ///
  /// With a non-empty list, `createKeys` only creates a key that decrypts
  /// with one of the entries. It goes through [keyTypes] in order, and for
  /// each type the device supports it takes the first entry here that works
  /// with that type:
  /// - [DecryptionAlgorithm.xWing] works beside every key type, where the
  ///   device supports it. The X-Wing key is a second key; the signing key
  ///   then doesn't decrypt, on iOS and macOS either.
  /// - [DecryptionAlgorithm.classical] works with [KeyType.rsa2048],
  ///   [KeyType.rsa3072] and [KeyType.ecdsaP256] only.
  ///
  /// So `keyTypes: [mlDsa65, ecdsaP256]` with
  /// `decryptionAlgorithms: [xWing, classical]` gives ML-DSA-65 with X-Wing
  /// where both exist, P-256 with X-Wing where only ML-DSA is missing, and
  /// P-256 with ECIES where X-Wing is missing. The key type decides first:
  /// a device with ML-DSA but without X-Wing skips ML-DSA-65, which couldn't
  /// decrypt, and creates P-256 with ECIES.
  /// [KeyCreationResult.decryptionAlgorithm] says what was chosen.
  ///
  /// If no combination works, `createKeys` fails with
  /// [BiometricError.notSupported] before any prompt and leaves an existing
  /// key for the alias in place. That is always the case on Windows, whose
  /// keys only sign.
  ///
  /// On iOS and macOS, RSA and P-256 keys can decrypt whether asked to or
  /// not, unless an X-Wing key was created. On Android a key only decrypts
  /// when asked to here.
  List<DecryptionAlgorithm>? decryptionAlgorithms;

  // === Prompt customization ===

  /// [Android] Subtitle text for the biometric prompt.
  String? promptSubtitle;

  /// [Android] Description text for the biometric prompt.
  String? promptDescription;

  /// [Android/iOS/macOS] Text for the cancel button in the biometric prompt.
  /// Android shows "Cancel" when null; iOS/macOS use the system's default.
  /// On iOS/macOS key creation only prompts when [enforceBiometric] is set.
  String? cancelButtonText;

  // === Key overwrite protection ===

  /// [All platforms] When `true`, key creation will fail with
  /// [BiometricError.keyAlreadyExists] if a key with the specified alias
  /// (or the default alias) already exists.
  ///
  /// When `false` (default), existing keys are silently replaced.
  bool? failIfExists;

  // === Non-interactive (no user authentication) key ===

  /// [Android/iOS/macOS] Whether the key requires user authentication at *use*
  /// time (signing/decryption). Defaults to `true`.
  ///
  /// When `false`, the key is created without a user-authentication constraint
  /// and can be used to sign/decrypt **without any biometric or device-credential
  /// prompt**. This is useful for a non-interactive, device-bound key that lives
  /// alongside an interactive (biometric) key under a different [keyAlias].
  ///
  /// Platform behaviour:
  /// - **Android**: the keystore key is generated without
  ///   `setUserAuthenticationRequired(true)`, and signing/decryption skip the
  ///   `BiometricPrompt`. They therefore also work without a foreground
  ///   activity, e.g. from a background `FlutterEngine` handling a
  ///   notification action.
  /// - **iOS/macOS**: the Secure Enclave key is created with only
  ///   `.privateKeyUsage` access control (no `.biometryAny`/`.userPresence`) and
  ///   `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, so signing never
  ///   prompts while the device is unlocked.
  /// - **Windows**: ignored — Windows Hello always authenticates.
  ///
  /// **Security note**: a non-interactive key provides device binding
  /// ("something you have") only; it does not verify user presence and cannot
  /// satisfy inherence-based SCA requirements.
  bool? requireAuthentication;

  // === Hardware key attestation (Android only) ===

  /// [Android] Server-issued, single-use challenge (1–128 bytes) for hardware
  /// key attestation. Requires Android 7.0 (API 24) or newer.
  ///
  /// When set, the keystore embeds the challenge in an X.509 attestation
  /// certificate for the new signing key, and `createKeys` returns the chain
  /// in [KeyCreationResult.attestationCertificateChain] so your server can
  /// verify that the key was generated in secure hardware (TEE or StrongBox).
  /// The plugin neither parses nor verifies the chain.
  ///
  /// Attestation is an explicit opt-in, so by default
  /// ([AttestationMode.enforceOnChallenge]) it fails instead of silently
  /// returning an unattested key ([attestationMode] can allow falling back):
  /// - [BiometricError.invalidInput]: the challenge is empty or longer than
  ///   128 bytes.
  /// - [BiometricError.notSupported]: the device's keystore cannot attest
  ///   the key.
  /// - [BiometricError.notAvailable]: the keystore reported a transient
  ///   failure (e.g. attestation keys are not provisioned yet). Retry later
  ///   with a fresh challenge. Detected on Android 13+; older versions report
  ///   [BiometricError.notSupported] instead.
  ///
  /// Other failures can have the same codes: an unavailable biometric sensor is
  /// [BiometricError.notAvailable] too. When attestation is what failed,
  /// [KeyCreationResult.attestationErrorCode] is set as well.
  ///
  /// The input checks (and [failIfExists]), the check for the screen lock or
  /// biometrics the key needs, and the prompt run before anything is deleted.
  /// A failure during key generation happens after the existing key under the
  /// same alias was removed, whether or not attestation caused it, and never
  /// leaves an unattested key behind. Use [failIfExists] or a fresh alias to
  /// protect an existing key.
  ///
  /// If StrongBox key generation fails, the plugin retries once in the TEE;
  /// the chain's `attestationSecurityLevel` tells your server which one
  /// produced the key. With a separate decryption key (Android's hybrid
  /// mode for a P-256 key that decrypts, or an X-Wing key) only the keystore
  /// *signing* key is attested; the software decryption key cannot be.
  ///
  /// **iOS/macOS/Windows**: setting this field to a valid challenge makes
  /// `createKeys` return [BiometricError.notSupported] without touching
  /// existing keys, unless [attestationMode] allows falling back. This deliberately departs from
  /// how other platform-specific fields are ignored: ignoring it would hand
  /// back an unattested key the caller believes is attested. Apple has no
  /// public API to attest an individual Secure Enclave key, and Windows
  /// attestation is not implemented.
  Uint8List? attestationChallenge;

  /// [All platforms] What `createKeys` does when [attestationChallenge] is
  /// provided but the key cannot be attested. Defaults to
  /// [AttestationMode.enforceOnChallenge]. Has no effect without a challenge.
  AttestationMode? attestationMode;

  /// [Android/iOS/macOS] Optional label for the fallback button.
  /// Overrides [cancelButtonText] on Android. Apple platforms keep Cancel
  /// separate and decide when to show the fallback button. Tapping the
  /// button returns [BiometricError.userFallback].
  /// Ignored when [useDeviceCredentials] is true or the label is blank.
  String? fallbackButtonText;

  // === PCI DSS / High-assurance policy controls ===

  /// [All platforms] When `true`, fail closed with [BiometricError.notSupported]
  /// if hardware-backed key storage cannot be ensured.
  ///
  /// Defaults to `null` (treated as `false`) for backward compatibility.
  /// - **Android**: checks the signing key and any wrapping key after
  ///   generation. Unknown or software backing fails the request. Use a
  ///   fresh alias with [failIfExists] to avoid losing the previous key
  ///   if this check fails during replacement.
  /// - **iOS/macOS**: skips software-wrapped [KeyType.rsa2048] and
  ///   [KeyType.rsa3072] keys and requires Secure Enclave backing. Include
  ///   [KeyType.ecdsaP256] or a supported ML-DSA type in [keyTypes].
  /// - **Windows**: always fails closed because Windows Hello does not expose
  ///   whether a key is TPM-backed.
  bool? requireHardwareBacked;

  /// [Android/iOS/macOS] When `true`, require the device to be unlocked to use
  /// the key.
  ///
  /// Defaults to `null` (treated as `false`) for backward compatibility.
  /// - **Android**: sets `setUnlockedDeviceRequired(true)` on signing and wrap
  ///   keys on API 28+, and fails closed with [BiometricError.notSupported] on
  ///   API < 28. Android recommends this from Android 15, because of bugs in
  ///   Android 12 to 14: without a PIN, pattern or password the key can't be
  ///   created ([BiometricError.passcodeNotSet]), removing that screen lock
  ///   deletes the key, and unlocking the device with a biometric that isn't
  ///   strong leaves the key locked.
  /// - **iOS/macOS**: uses `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` for
  ///   non-interactive keys instead of
  ///   `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`.
  /// - **Windows**: inherently requires an interactive unlocked session.
  bool? unlockedDeviceRequired;
}

/// Configuration for signature creation (all platforms).
///
/// Fields are documented with which platform(s) they apply to.
class CreateSignatureConfig {
  // === Prompt customization ===

  /// [Android] Subtitle text for the biometric prompt.
  String? promptSubtitle;

  /// [Android] Description text for the biometric prompt.
  String? promptDescription;

  /// [Android/iOS/macOS] Text for the cancel button in the biometric prompt.
  /// Android shows "Cancel" when null; iOS/macOS use the system's default.
  String? cancelButtonText;

  /// [Android/iOS/macOS] On Android, whether to allow device credentials
  /// (PIN/pattern) as fallback. On iOS/macOS, true only turns off
  /// [fallbackButtonText]: the key's [CreateKeysConfig.useDeviceCredentials]
  /// decides whether the passcode is allowed.
  bool? allowDeviceCredentials;

  /// [Android/iOS/macOS] Optional label for the fallback button.
  /// Overrides [cancelButtonText] on Android. Apple platforms keep Cancel
  /// separate and decide when to show the fallback button. Tapping the
  /// button returns [BiometricError.userFallback].
  /// Ignored when [allowDeviceCredentials] is true or the label is blank.
  /// Apple requires a known biometric-only key and ignores this label during
  /// legacy RSA migration.
  String? fallbackButtonText;

  /// Set by the compliance layer for checks inside the native key operation.
  KeyUseRequirements? keyUseRequirements;
}

/// Configuration for decryption (all platforms).
///
/// Fields are documented with which platform(s) they apply to.
/// Note: Decryption is not supported on Windows.
class DecryptConfig {
  // === Prompt customization ===

  /// [Android] Subtitle text for the biometric prompt.
  String? promptSubtitle;

  /// [Android] Description text for the biometric prompt.
  String? promptDescription;

  /// [Android/iOS/macOS] Text for the cancel button in the biometric prompt.
  /// Android shows "Cancel" when null; iOS/macOS use the system's default.
  String? cancelButtonText;

  /// [Android/iOS/macOS] On Android, whether to allow device credentials
  /// (PIN/pattern) as fallback. On iOS/macOS, true only turns off
  /// [fallbackButtonText]: the key's [CreateKeysConfig.useDeviceCredentials]
  /// decides whether the passcode is allowed.
  bool? allowDeviceCredentials;

  // === HPKE ===

  /// [Android/iOS/macOS] The HPKE `info` value the sender sealed the payload
  /// with, for a key created with [DecryptionAlgorithm.xWing]. Null and empty
  /// both mean no `info`, which is what HPKE libraries default to.
  ///
  /// `info` ties a ciphertext to its purpose: a payload sealed with one value
  /// only opens with the same value. At most 65535 bytes.
  ///
  /// A key that decrypts with RSA-OAEP or ECIES has nothing to bind it to, so
  /// a non-empty value with such a key returns [BiometricError.invalidInput]
  /// before any prompt.
  Uint8List? info;

  /// [Android/iOS/macOS] Optional label for the fallback button.
  /// Overrides [cancelButtonText] on Android. Apple platforms keep Cancel
  /// separate and decide when to show the fallback button. Tapping the
  /// button returns [BiometricError.userFallback].
  /// Ignored when [allowDeviceCredentials] is true or the label is blank.
  /// Apple requires a known biometric-only key and ignores this label during
  /// legacy RSA migration or X-Wing decryption.
  String? fallbackButtonText;

  /// [Android/iOS/macOS] Controls whether legacy RSAES-PKCS1-v1_5 decryption
  /// fallback is permitted for keys created before OAEP-only enforcement.
  ///
  /// Defaults to `null` (preserves legacy pre-v11.1.0 compatibility). When set
  /// to `false`, RSAES-PKCS1-v1_5 decryption fallback is strictly disabled even
  /// for legacy keys, reducing exposure to padding-oracle attacks.
  bool? allowLegacyRsaPkcs1;

  /// Set by the compliance layer for checks inside the native key operation.
  KeyUseRequirements? keyUseRequirements;
}

/// Output format for public keys.
enum KeyFormat {
  /// Base64-encoded DER (SubjectPublicKeyInfo).
  base64,

  /// PEM format with BEGIN/END PUBLIC KEY headers.
  pem,

  /// Hexadecimal-encoded DER.
  hex,

  /// Raw DER bytes (returned via publicKeyBytes on [KeyCreationResult]; [KeyInfo] and [SignatureResult] have no byte field and return Base64 in publicKey).
  raw,
}

/// Output format for cryptographic signatures.
enum SignatureFormat {
  /// Base64-encoded signature bytes.
  base64,

  /// Hexadecimal-encoded signature bytes.
  hex,

  /// Raw signature bytes (returned via `signatureBytes`).
  raw,
}

/// Input format for encrypted payloads to decrypt.
enum PayloadFormat {
  /// Base64-encoded ciphertext.
  base64,

  /// Hexadecimal-encoded ciphertext.
  hex,

  /// Raw UTF-8 string (not recommended for binary data).
  raw,
}

@HostApi()
abstract class BiometricSignatureApi {
  /// Checks if biometric authentication is available.
  ///
  /// [biometricStrength] is the class of biometric to check for on Android
  /// (`null` means [BiometricStrength.strong]). Other platforms ignore it.
  /// [BiometricStrength.weak] only applies to `simplePrompt`; see its docs.
  /// It is a named parameter so that existing calls without it still compile.
  @async
  BiometricAvailability biometricAuthAvailable({
    BiometricStrength? biometricStrength,
  });

  /// Creates a new key pair.
  ///
  /// [keyAlias] is an optional alias for the key. When null, the default
  /// alias is used. Different aliases create independent key pairs.
  /// [config] contains platform-specific options. See [CreateKeysConfig].
  /// [keyFormat] specifies the output format for the public key.
  /// [promptMessage] is the message shown to the user during authentication.
  @async
  KeyCreationResult createKeys(
    String? keyAlias,
    CreateKeysConfig? config,
    KeyFormat keyFormat,
    String? promptMessage,
  );

  /// Creates a signature.
  ///
  /// [payload] is the data to sign.
  /// [keyAlias] specifies which key to sign with. Defaults to the default alias.
  /// [config] contains platform-specific options. See [CreateSignatureConfig].
  /// [signatureFormat] specifies the output format for the signature.
  /// [keyFormat] specifies the output format for the public key.
  /// [promptMessage] is the message shown to the user during authentication.
  @async
  SignatureResult createSignature(
    String payload,
    String? keyAlias,
    CreateSignatureConfig? config,
    SignatureFormat signatureFormat,
    KeyFormat keyFormat,
    String? promptMessage,
  );

  /// Creates a signature from raw bytes.
  ///
  /// [payload] is the raw byte data to sign.
  /// [keyAlias] specifies which key to sign with. Defaults to the default alias.
  /// [config] contains platform-specific options. See [CreateSignatureConfig].
  /// [signatureFormat] specifies the output format for the signature.
  /// [keyFormat] specifies the output format for the public key.
  /// [promptMessage] is the message shown to the user during authentication.
  @async
  SignatureResult createSignatureFromBytes(
    Uint8List payload,
    String? keyAlias,
    CreateSignatureConfig? config,
    SignatureFormat signatureFormat,
    KeyFormat keyFormat,
    String? promptMessage,
  );

  /// Decrypts data.
  ///
  /// Note: Not supported on Windows.
  /// [payload] is the encrypted data.
  /// [keyAlias] specifies which key to decrypt with. Defaults to the default alias.
  /// [payloadFormat] specifies the format of the encrypted data.
  /// [config] contains platform-specific options. See [DecryptConfig].
  /// [promptMessage] is the message shown to the user during authentication.
  @async
  DecryptResult decrypt(
    String payload,
    String? keyAlias,
    PayloadFormat payloadFormat,
    DecryptConfig? config,
    String? promptMessage,
  );

  /// Decrypts data and returns the plaintext as bytes.
  ///
  /// The same operation as [decrypt], with the same keys and prompts, but
  /// binary on both sides: [payload] is the ciphertext itself and the
  /// plaintext comes back in [DecryptResult.decryptedBytes], whatever it
  /// contains. [decrypt] can only return plaintext that is UTF-8 text.
  ///
  /// Note: Not supported on Windows.
  /// [payload] is the encrypted data. An empty payload returns
  /// [BiometricError.invalidInput] without showing a prompt.
  /// [keyAlias] specifies which key to decrypt with. Defaults to the default alias.
  /// [config] contains platform-specific options. See [DecryptConfig].
  /// [promptMessage] is the message shown to the user during authentication.
  @async
  DecryptResult decryptBytes(
    Uint8List payload,
    String? keyAlias,
    DecryptConfig? config,
    String? promptMessage,
  );

  /// The decryption algorithms `createKeys` can create a key for on this
  /// device, without prompting or creating anything.
  ///
  /// [algorithmsToCheck] limits the answer to those algorithms; null checks
  /// every one. Like `supportedKeyTypes`, this is about the algorithms
  /// only: it does not look at biometric enrollment or the screen lock.
  ///
  /// - Android always supports [DecryptionAlgorithm.classical].
  ///   [DecryptionAlgorithm.xWing] needs the opt-in native library.
  /// - Apple requires a Secure Enclave. X-Wing also needs the Data Protection
  ///   Keychain and a working CryptoKit or portable provider.
  /// - **Windows**: none. Windows Hello keys can't decrypt.
  @async
  List<DecryptionAlgorithm> supportedDecryptionAlgorithms(
    List<DecryptionAlgorithm>? algorithmsToCheck,
  );

  /// Deletes keys for a specific alias.
  ///
  /// [keyAlias] specifies which key to delete. When null, deletes the
  /// default alias only. Other aliases are not affected.
  @async
  bool deleteKeys(String? keyAlias);

  /// Deletes all biometric keys across all aliases.
  ///
  /// This is a destructive operation that removes every key managed by
  /// this plugin. Use [deleteKeys] for targeted deletion.
  @async
  bool deleteAllKeys();

  /// Lists the aliases that currently have a key, without prompting.
  ///
  /// The default alias is returned as `null`. On Windows, aliases are
  /// tracked in app settings, which are deleted on uninstall while Windows
  /// Hello keys are not, so after a reinstall only the default key is found.
  @async
  List<String?> listKeyAliases();

  /// Gets detailed information about existing biometric keys.
  ///
  /// [keyAlias] specifies which key to query. Defaults to the default alias.
  /// Returns key metadata including the key's type, validity, and public keys.
  @async
  KeyInfo getKeyInfo(String? keyAlias, bool checkValidity, KeyFormat keyFormat);

  /// Performs simple biometric authentication without cryptographic operations.
  ///
  /// This is useful for:
  /// - Quick re-authentication flows
  /// - Confirming user presence before sensitive operations
  /// - Simple access control without key management
  ///
  /// [promptMessage] is the main message shown to the user (title on Android).
  /// [config] contains optional platform-specific configuration.
  ///
  /// Returns a [SimplePromptResult] indicating success or failure.
  @async
  SimplePromptResult simplePrompt(
    String promptMessage,
    SimplePromptConfig? config,
  );

  /// Checks whether the device has a screen lock (PIN, pattern, password, or
  /// passcode) configured.
  ///
  /// This is a precondition for biometric enrollment on most platforms, but
  /// the precise meaning of `true` varies per platform:
  ///
  /// - **Android**: Authoritative. Uses `KeyguardManager.isDeviceSecure()`
  ///   and reports exactly whether a lock credential is enrolled.
  /// - **iOS/macOS**: Evaluates `LAPolicy.deviceOwnerAuthentication` and
  ///   maps `kLAErrorPasscodeNotSet` to `false`. Any other failure to
  ///   evaluate the policy (e.g. on unusual or very old devices) is treated
  ///   as `true` to avoid false negatives. Therefore `true` means
  ///   "lock is set **or** indeterminate". If you need a stronger guarantee,
  ///   rely on the reactive [BiometricError.passcodeNotSet] surfaced during
  ///   the next operation.
  /// - **Windows**: Reports **Windows Hello availability**, not generic
  ///   screen-lock state. Uses
  ///   `KeyCredentialManager.IsSupportedAsync()`, which requires a Windows
  ///   Hello PIN to be provisioned. Password-only local accounts will get
  ///   `false` here even though a screen lock is set. Treat the Windows
  ///   return value as "can this device use Windows Hello for biometric
  ///   operations?" rather than a direct equivalent of the Android check.
  ///
  /// Returns `true` if the device has a screen lock configured (or the
  /// platform-specific equivalent described above).
  @async
  bool isDeviceLockSet();

  /// The key types `createKeys` can create on this device, without
  /// prompting or creating anything that persists.
  ///
  /// [typesToCheck] limits the answer to those types; null checks every one.
  /// Checking fewer can be cheaper: on iOS and macOS, the first ML-DSA check
  /// of a process generates a throwaway Secure Enclave key.
  ///
  /// This is about the algorithms only: it does not look at biometric
  /// enrollment or the screen lock (see `biometricAuthAvailable` and
  /// `isDeviceLockSet`).
  ///
  /// - **Android**: [KeyType.mlDsa65] and [KeyType.mlDsa87] need Android 17+
  ///   and a TEE running KeyMint 5 or later. The other types are always
  ///   supported.
  /// - **iOS/macOS**: every type needs a Secure Enclave. The ML-DSA types
  ///   also need iOS 26+ / macOS 26+. [KeyType.ecdsaP384] is never
  ///   supported.
  /// - **Windows**: only [KeyType.rsa2048].
  @async
  List<KeyType> supportedKeyTypes(List<KeyType>? typesToCheck);
}

/// Configuration for simple biometric prompt (authentication without crypto ops).
///
/// This allows customization of the biometric prompt across platforms.
class SimplePromptConfig {
  /// [Android] Subtitle text displayed below the title in the biometric prompt.
  String? subtitle;

  /// [Android] Description text displayed in the biometric prompt body.
  String? description;

  /// [Android/iOS/macOS] Text for the cancel/negative button.
  /// Default: "Cancel" on Android, system default on iOS/macOS.
  String? cancelButtonText;

  /// [Android/iOS/macOS] Whether to allow device credentials (PIN/pattern/passcode)
  /// as a fallback for biometric authentication.
  ///
  /// When true:
  /// - Android: Shows "Use PIN" option after biometric failure
  /// - iOS/macOS: Uses .deviceOwnerAuthentication policy
  /// - Windows: Not applicable (Windows Hello handles fallback internally)
  ///
  /// Default: false (biometric-only authentication)
  bool? allowDeviceCredentials;

  /// [Android] The required biometric strength level.
  ///
  /// - strong: Only Class 3 biometrics (e.g., fingerprint, in-screen fingerprint)
  /// - weak: Class 2 biometrics allowed (e.g., face unlock without depth).
  ///   `simplePrompt` is the only call that accepts them: a Class 2
  ///   biometric can never unlock a key. See [BiometricStrength.weak].
  ///
  /// Note: iOS/macOS always use strong biometrics. Windows Hello also uses strong.
  /// If strong biometrics are not available but weak are, and strength is set to
  /// strong, authentication will fail with [BiometricError.notEnrolled].
  ///
  /// Default: strong
  BiometricStrength? biometricStrength;

  /// [Android/iOS/macOS] Optional label for the fallback button.
  /// Overrides [cancelButtonText] on Android. Apple platforms keep Cancel
  /// separate and decide when to show the fallback button. Tapping the
  /// button returns [BiometricError.userFallback].
  /// Ignored when [allowDeviceCredentials] is true or the label is blank.
  String? fallbackButtonText;
}

/// Result from simple biometric prompt authentication.
class SimplePromptResult {
  /// Whether authentication was successful.
  bool? success;

  /// Error message if authentication failed.
  /// This is a human-readable description of what went wrong.
  String? error;

  /// Standardized error code if authentication failed.
  /// Use this for programmatic error handling.
  BiometricError? code;

  /// The type of authentication used to complete this operation.
  ///
  /// Inferred on Apple platforms (iOS/macOS), authoritative on Android.
  /// See [AuthenticationType] for how inference is performed when the
  /// platform does not report the method directly.
  AuthenticationType? authenticationType;
}

// Keep new message types at the end to preserve existing codec tags.
/// Opt-in checks on the stored key before signing or decrypting.
/// A missing requirement object preserves the original native behavior.
class KeyUseRequirements {
  late bool authentication;
  late bool hardware;
  late bool unlocked;
  late bool enrollment;
  late bool biometricOnly;
}

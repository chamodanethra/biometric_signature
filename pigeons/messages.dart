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
    cppOptions: CppOptions(namespace: 'biometric_signature'),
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

  /// The system canceled the operation (e.g., app went to background).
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
  /// - **Android**: Maps from `ERROR_NO_DEVICE_CREDENTIAL` (cause code 14).
  ///   Only surfaces when `allowDeviceCredentials: true` is set; for
  ///   biometric-only flows Android reports [notAvailable] or [notEnrolled]
  ///   instead.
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
  List<BiometricType?>? availableBiometrics;
  String? reason;
}

class KeyCreationResult {
  String? publicKey;
  Uint8List? publicKeyBytes;
  String? error;
  BiometricError? code;

  /// The algorithm of the new signing key. See [KeyInfo.algorithm].
  String? algorithm;

  /// The size of the new signing key. See [KeyInfo.keySize].
  int? keySize;
  String? decryptingPublicKey;
  String? decryptingAlgorithm;
  int? decryptingKeySize;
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

  /// Why the key was created without attestation although
  /// [CreateKeysConfig.attestationChallenge] was provided.
  ///
  /// Set only when [CreateKeysConfig.attestationMode] allowed falling back to
  /// an unattested key: [BiometricError.notSupported] when the device or
  /// platform cannot attest keys, [BiometricError.notAvailable] when the
  /// keystore reported a transient failure. Null when the key is attested,
  /// when no challenge was provided, and for [AttestationMode.disabled].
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

  /// The algorithm of the key that signed. See [KeyInfo.algorithm].
  String? algorithm;

  /// The size of the key that signed. See [KeyInfo.keySize].
  int? keySize;

  /// The type of authentication used to complete this operation.
  ///
  /// Inferred on Apple platforms (iOS/macOS), authoritative on Android.
  /// See [AuthenticationType] for how inference is performed when the
  /// platform does not report the method directly.
  AuthenticationType? authenticationType;
}

class DecryptResult {
  String? decryptedData;
  String? error;
  BiometricError? code;

  /// The type of authentication used to complete this operation.
  ///
  /// Inferred on Apple platforms (iOS/macOS), authoritative on Android.
  /// See [AuthenticationType] for how inference is performed when the
  /// platform does not report the method directly.
  AuthenticationType? authenticationType;
}

/// Detailed information about existing biometric keys.
class KeyInfo {
  /// Whether any biometric key exists on the device.
  bool? exists;

  /// Whether the key is still valid (not invalidated by biometric changes).
  /// Only populated when `checkValidity: true` is passed.
  bool? isValid;

  /// The algorithm of the signing key: `"RSA"`, `"EC"`, `"ML-DSA-65"` or
  /// `"ML-DSA-87"`.
  String? algorithm;

  /// The key size in bits: the modulus size for RSA (2048 or 3072), the curve
  /// size for EC (256 or 384), and the public key size for ML-DSA (15616 for
  /// ML-DSA-65, 20736 for ML-DSA-87).
  int? keySize;

  /// Whether the key is in hybrid mode (separate signing and decryption keys).
  bool? isHybridMode;

  /// Signing key public key (formatted according to the requested format).
  String? publicKey;

  /// Decryption key public key for hybrid mode.
  String? decryptingPublicKey;

  /// Algorithm of the decryption key (hybrid mode only).
  String? decryptingAlgorithm;

  /// Key size of the decryption key in bits (hybrid mode only).
  int? decryptingKeySize;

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
  /// In Android hybrid mode this describes the signing key only; the
  /// decryption key is a software key wrapped by a keystore AES key. Null on
  /// Windows, and on Android if the key's metadata can't be read.
  KeySecurityLevel? securityLevel;

  /// Whether signing and decryption require user authentication.
  ///
  /// `false` for keys created with [CreateKeysConfig.requireAuthentication]
  /// set to `false`. Always `true` on Windows.
  bool? requiresAuthentication;

  /// Whether enrolling or removing a fingerprint or face permanently
  /// invalidates the key.
  ///
  /// This is the key's effective setting, which can differ from
  /// [CreateKeysConfig.setInvalidatedByBiometricEnrollment]: Android 6
  /// (API 23) always invalidates, and on iOS/macOS a key that accepts the
  /// device passcode is never invalidated.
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
}

/// The cryptographic algorithm to use for key generation.
///
/// Not every platform or device can create every type. `createKeys` fails with
/// [BiometricError.notSupported] instead of substituting another algorithm
/// (the one exception is Windows, which has always created an RSA-2048 key for
/// [ecdsa]). Check `isSignatureTypeSupported` first when the choice matters.
///
/// More types may be added in minor releases, so avoid exhaustive switches
/// over this enum.
enum SignatureType {
  /// RSA-2048, signing with RSASSA-PKCS1-v1_5 and SHA-256 (Android: native,
  /// iOS/macOS: hybrid mode with Secure Enclave EC, Windows: Windows Hello).
  rsa,

  /// ECDSA P-256 with SHA-256 (hardware-backed on Android, iOS and macOS).
  ecdsa,

  /// RSA-3072, signing with RSASSA-PKCS1-v1_5 and SHA-256.
  ///
  /// - **Android**: generated in the TEE. StrongBox only supports RSA-2048,
  ///   so this type never uses it.
  /// - **iOS/macOS**: the same hybrid mode as [rsa], with a larger key.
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
  /// ML-DSA keys can only sign: `enableDecryption` and `decrypt` are rejected.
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

/// Configuration for key creation (all platforms).
///
/// Fields are documented with which platform(s) they apply to.
/// Windows ignores most fields as it only supports RSA with mandatory
/// Windows Hello authentication.
class CreateKeysConfig {
  // === Cross-platform options (availability varies by platform) ===

  /// The cryptographic algorithm to use. Defaults to [SignatureType.rsa].
  ///
  /// A type the device cannot create fails with [BiometricError.notSupported]
  /// and leaves any existing key for the alias in place. Windows only
  /// supports RSA-2048: it also creates one for [SignatureType.ecdsa], and
  /// rejects every other type.
  SignatureType? signatureType;

  /// [Android/iOS/macOS] Whether to require biometric authentication
  /// during key creation. Windows always authenticates via Windows Hello.
  bool? enforceBiometric;

  /// [Android/iOS/macOS] Whether to invalidate the key when new biometrics
  /// are enrolled. Defaults to `true` on all platforms. Not supported on Windows.
  ///
  /// **Security Note**: When `true`, keys become invalid if fingerprints/faces
  /// are added or removed, preventing unauthorized access if an attacker
  /// enrolls their own biometrics on a compromised device. The app must then
  /// create a new key and re-enroll its public key with the server.
  ///
  /// Platform behaviour:
  /// - **Android**: maps to `KeyGenParameterSpec.Builder`
  ///   `.setInvalidatedByBiometricEnrollment(...)`. API 23 has no such setter,
  ///   so keys there are always invalidated on enrollment changes.
  /// - **iOS/macOS**: selects the Secure Enclave access-control flag —
  ///   `.biometryCurrentSet` when `true`, `.biometryAny` when `false`.
  /// - **Windows**: ignored — Windows Hello manages key lifetime itself.
  ///
  /// Ignored when [requireAuthentication] is `false`: a key with no
  /// user-authentication constraint is not tied to the enrolled biometric set.
  bool? setInvalidatedByBiometricEnrollment;

  /// [Android/iOS/macOS] Whether to allow device credentials (PIN/pattern/passcode)
  /// as fallback for biometric authentication. Not supported on Windows.
  bool? useDeviceCredentials;

  /// [Android] Whether to enable decryption capability for the key.
  /// On iOS/macOS, decryption is always available with RSA and P-256 keys.
  ///
  /// Only [SignatureType.rsa], [SignatureType.rsa3072] and
  /// [SignatureType.ecdsa] keys can decrypt. On Android, iOS and macOS,
  /// setting this for [SignatureType.ecdsaP384] or an ML-DSA type fails with
  /// [BiometricError.invalidInput].
  bool? enableDecryption;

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
  /// - [BiometricError.notSupported]: Android 6 (API 23), or the device's
  ///   keystore cannot attest the key.
  /// - [BiometricError.notAvailable]: the keystore reported a transient
  ///   failure (e.g. attestation keys are not provisioned yet). Retry later
  ///   with a fresh challenge. Detected on Android 13+; older versions report
  ///   [BiometricError.notSupported] instead.
  ///
  /// The input checks (and [failIfExists]) run before anything is deleted. A
  /// failure during key generation happens after the existing key under the
  /// same alias was removed — as with any `createKeys` failure — and never
  /// leaves an unattested key behind. Use [failIfExists] or a fresh alias to
  /// protect an existing key.
  ///
  /// If StrongBox key generation fails, the plugin retries once in the TEE;
  /// the chain's `attestationSecurityLevel` tells your server which one
  /// produced the key. In hybrid mode (`signatureType: ecdsa` +
  /// `enableDecryption: true`) only the keystore EC *signing* key is attested;
  /// the software-generated decryption key cannot be.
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

  /// [Android] Whether to allow device credentials (PIN/pattern) as fallback.
  bool? allowDeviceCredentials;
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

  /// [Android] Whether to allow device credentials (PIN/pattern) as fallback.
  bool? allowDeviceCredentials;
}

/// Output format for public keys.
enum KeyFormat {
  /// Base64-encoded DER (SubjectPublicKeyInfo).
  base64,

  /// PEM format with BEGIN/END PUBLIC KEY headers.
  pem,

  /// Hexadecimal-encoded DER.
  hex,

  /// Raw DER bytes (returned via `publicKeyBytes`).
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
  /// Returns key metadata including algorithm, size, validity, and public keys.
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

  /// Whether `createKeys` can create a key of exactly this [type] on this
  /// device, without prompting or creating anything that persists.
  ///
  /// This is about the algorithm only: it does not look at biometric
  /// enrollment or the screen lock (see `biometricAuthAvailable` and
  /// `isDeviceLockSet`).
  ///
  /// - **Android**: [SignatureType.mlDsa65] and [SignatureType.mlDsa87] need
  ///   Android 17+ and a TEE running KeyMint 5 or later. The other types are
  ///   always supported.
  /// - **iOS/macOS**: the ML-DSA types need iOS 26+ / macOS 26+ and a Secure
  ///   Enclave that can generate them. [SignatureType.ecdsaP384] is never
  ///   supported.
  /// - **Windows**: only [SignatureType.rsa]. `createKeys` still accepts
  ///   [SignatureType.ecdsa] there, but creates an RSA-2048 key for it.
  @async
  bool isSignatureTypeSupported(SignatureType type);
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

import 'dart:typed_data';

import 'biometric_signature_platform_interface.dart';

export 'biometric_signature_platform_interface.dart'
    show
        AttestationMode,
        AuthenticationType,
        CreateKeysConfig,
        CreateSignatureConfig,
        DecryptConfig,
        SignatureType,
        KeyFormat,
        SignatureFormat,
        PayloadFormat,
        BiometricError,
        BiometricType,
        BiometricStrength,
        BiometricAvailability,
        KeyCreationResult,
        SignatureResult,
        DecryptResult,
        KeyInfo,
        KeySecurityLevel,
        SimplePromptConfig,
        SimplePromptResult;

/// High-level API for interacting with the Biometric Signature plugin.
class BiometricSignature {
  /// Creates a new biometric-protected key pair.
  ///
  /// [keyAlias] is an optional name for this key pair. Different aliases
  /// create independent key pairs, allowing apps to manage multiple keys
  /// (e.g., one for auth, one for payment signing). When null, the default
  /// alias is used.
  /// [config] contains platform-specific options. See [CreateKeysConfig] for
  /// available options and which platforms they apply to.
  /// [keyFormat] specifies the output format for the public key.
  /// [promptMessage] is the message shown during biometric authentication.
  ///
  /// Returns a [KeyCreationResult] containing the public key or error details.
  Future<KeyCreationResult> createKeys({
    String? keyAlias,
    CreateKeysConfig? config,
    KeyFormat keyFormat = KeyFormat.base64,
    String? promptMessage,
  }) async {
    return BiometricSignaturePlatform.instance.createKeys(
      keyAlias,
      config,
      keyFormat,
      promptMessage,
    );
  }

  /// Creates a digital signature using biometric authentication.
  ///
  /// [payload] is the data to sign, encoded as UTF-8. An empty payload returns
  /// [BiometricError.invalidInput] without showing a prompt; Android also
  /// rejects a whitespace-only one.
  /// [keyAlias] specifies which key to sign with. Defaults to the default alias.
  /// [config] contains platform-specific options. See [CreateSignatureConfig].
  /// [signatureFormat] specifies the output format for the signature.
  /// [keyFormat] specifies the output format for the public key.
  /// [promptMessage] is the message shown during biometric authentication.
  ///
  /// Returns a [SignatureResult] containing the signature or error details.
  Future<SignatureResult> createSignature({
    required String payload,
    String? keyAlias,
    CreateSignatureConfig? config,
    SignatureFormat signatureFormat = SignatureFormat.base64,
    KeyFormat keyFormat = KeyFormat.base64,
    String? promptMessage,
  }) async {
    return BiometricSignaturePlatform.instance.createSignature(
      payload,
      keyAlias,
      config,
      signatureFormat,
      keyFormat,
      promptMessage,
    );
  }

  /// Creates a digital signature from raw bytes using biometric authentication.
  ///
  /// [payload] is the raw byte data to sign. An empty payload returns
  /// [BiometricError.invalidInput] without showing a prompt.
  /// [keyAlias] specifies which key to sign with. Defaults to the default alias.
  /// [config] contains platform-specific options. See [CreateSignatureConfig].
  /// [signatureFormat] specifies the output format for the signature.
  /// [keyFormat] specifies the output format for the public key.
  /// [promptMessage] is the message shown during biometric authentication.
  ///
  /// Returns a [SignatureResult] containing the signature or error details.
  Future<SignatureResult> createSignatureFromBytes({
    required Uint8List payload,
    String? keyAlias,
    CreateSignatureConfig? config,
    SignatureFormat signatureFormat = SignatureFormat.base64,
    KeyFormat keyFormat = KeyFormat.base64,
    String? promptMessage,
  }) async {
    return BiometricSignaturePlatform.instance.createSignatureFromBytes(
      payload,
      keyAlias,
      config,
      signatureFormat,
      keyFormat,
      promptMessage,
    );
  }

  /// Decrypts data using biometric authentication.
  ///
  /// Note: Not supported on Windows.
  ///
  /// [payload] is the encrypted data. A payload that is empty, whitespace-only
  /// or can't be decoded as [payloadFormat] returns
  /// [BiometricError.invalidInput] without showing a prompt. Base64 uses the
  /// standard alphabet: spaces, tabs and line breaks are ignored, and any other
  /// character outside it makes the payload invalid.
  /// [keyAlias] specifies which key to decrypt with. Defaults to the default alias.
  /// [payloadFormat] specifies the format of the encrypted data.
  /// [config] contains platform-specific options. See [DecryptConfig].
  /// [promptMessage] is the message shown during biometric authentication.
  ///
  /// Returns a [DecryptResult] containing the decrypted data or error details.
  Future<DecryptResult> decrypt({
    required String payload,
    required PayloadFormat payloadFormat,
    String? keyAlias,
    DecryptConfig? config,
    String? promptMessage,
  }) async {
    return BiometricSignaturePlatform.instance.decrypt(
      payload,
      keyAlias,
      payloadFormat,
      config,
      promptMessage,
    );
  }

  /// Deletes biometric key material for a specific alias.
  ///
  /// [keyAlias] specifies which key to delete. When null, deletes the
  /// default alias only. Other aliases are not affected.
  ///
  /// Returns `true` if keys were deleted or no keys existed for the alias.
  Future<bool> deleteKeys({String? keyAlias}) async {
    return BiometricSignaturePlatform.instance.deleteKeys(keyAlias);
  }

  /// Deletes all biometric key material across all aliases.
  ///
  /// This is a destructive operation. Use [deleteKeys] with a specific
  /// alias for targeted deletion.
  ///
  /// Returns `true` if all keys were deleted.
  Future<bool> deleteAllKeys() async {
    return BiometricSignaturePlatform.instance.deleteAllKeys();
  }

  /// Lists the aliases that currently have a key, without prompting.
  ///
  /// The default alias (a `null` [createKeys] `keyAlias`) is returned as
  /// `null`. Use this to find keys your app's own records have lost track
  /// of, e.g. on iOS/macOS, where keychain keys survive an uninstall that
  /// clears the app's preferences.
  ///
  /// On Windows, the plugin tracks aliases in the app's local settings,
  /// which are deleted on uninstall while Windows Hello keys are not. After a
  /// reinstall only the default key is found there.
  Future<List<String?>> listKeyAliases() async {
    return BiometricSignaturePlatform.instance.listKeyAliases();
  }

  /// Determines whether biometric authentication is available on the device.
  ///
  /// [biometricStrength] is the class of biometric to check for on Android;
  /// iOS, macOS and Windows ignore it. Keep the default,
  /// [BiometricStrength.strong], before creating or using keys. Pass
  /// [BiometricStrength.weak] only before a [simplePrompt] that accepts weak
  /// biometrics: a Class 2 biometric can never unlock a key (see
  /// [BiometricStrength.weak]).
  ///
  /// Returns a [BiometricAvailability] with details about available biometrics.
  Future<BiometricAvailability> biometricAuthAvailable({
    BiometricStrength biometricStrength = BiometricStrength.strong,
  }) async {
    return BiometricSignaturePlatform.instance
        .biometricAuthAvailableWithStrength(biometricStrength);
  }

  /// Gets detailed information about existing biometric keys.
  ///
  /// [keyAlias] specifies which key to query. Defaults to the default alias.
  /// [checkValidity] whether to verify key hasn't been invalidated.
  /// [keyFormat] output format for the public key.
  ///
  /// Returns a [KeyInfo] with key metadata.
  Future<KeyInfo> getKeyInfo({
    String? keyAlias,
    bool checkValidity = false,
    KeyFormat keyFormat = KeyFormat.base64,
  }) async {
    return BiometricSignaturePlatform.instance.getKeyInfo(
      keyAlias,
      checkValidity,
      keyFormat,
    );
  }

  /// Checks whether a hardware-backed signing key currently exists.
  ///
  /// [keyAlias] specifies which key to check. Defaults to the default alias.
  /// This is a convenience wrapper around [getKeyInfo].
  Future<bool> biometricKeyExists({
    String? keyAlias,
    bool checkValidity = false,
  }) async {
    final info = await getKeyInfo(
      keyAlias: keyAlias,
      checkValidity: checkValidity,
    );
    return (info.exists ?? false) && (info.isValid ?? true);
  }

  /// Performs simple biometric authentication without cryptographic operations.
  ///
  /// This is useful for:
  /// - Quick re-authentication flows (e.g., unlock app after timeout)
  /// - Confirming user presence before sensitive operations
  /// - Simple access control without key management overhead
  ///
  /// Unlike [createSignature] or [createKeys], this method does not require
  /// any key material and simply verifies the user's biometric identity.
  ///
  /// [promptMessage] is the main message shown to the user. On Android, this
  /// is used as the dialog title. On iOS/macOS, this is the localized reason.
  ///
  /// [config] contains optional platform-specific configuration. See [SimplePromptConfig].
  ///
  /// Returns a [SimplePromptResult] indicating success or failure with error details.
  Future<SimplePromptResult> simplePrompt({
    required String promptMessage,
    SimplePromptConfig? config,
  }) async {
    return BiometricSignaturePlatform.instance.simplePrompt(
      promptMessage,
      config,
    );
  }

  /// Checks whether the device has a screen lock (PIN, pattern, password, or
  /// passcode) configured.
  ///
  /// This is a precondition for biometric enrollment on most platforms. If
  /// this returns `false`, the user typically needs to set up a device lock
  /// before biometrics can be used.
  ///
  /// Platform behavior — note the semantics differ:
  /// - **Android**: Authoritative. `KeyguardManager.isDeviceSecure()`.
  /// - **iOS/macOS**: Evaluates `LAPolicy.deviceOwnerAuthentication`.
  ///   Returns `false` only for the specific `kLAErrorPasscodeNotSet` error;
  ///   other failures to evaluate the policy fall through to `true` to avoid
  ///   false negatives, so `true` means "set **or** indeterminate". For a
  ///   stronger guarantee, rely on [BiometricError.passcodeNotSet] surfaced
  ///   by the next real operation.
  /// - **Windows**: Reports **Windows Hello availability** (via
  ///   `KeyCredentialManager.IsSupportedAsync()`), not generic screen-lock
  ///   state. A Windows Hello PIN is required for `true`; password-only
  ///   accounts get `false` even with a screen lock configured.
  Future<bool> isDeviceLockSet() async {
    return BiometricSignaturePlatform.instance.isDeviceLockSet();
  }

  /// Whether [createKeys] can create a key of exactly this [type] on this
  /// device. Never prompts, and creates nothing that persists.
  ///
  /// Support for the newer types depends on the OS version and the device's
  /// secure hardware, so check before offering one:
  ///
  /// ```dart
  /// final type = await biometricSignature
  ///         .isSignatureTypeSupported(SignatureType.mlDsa65)
  ///     ? SignatureType.mlDsa65
  ///     : SignatureType.ecdsa;
  /// ```
  ///
  /// This is about the algorithm only. It says nothing about biometric
  /// enrollment or the screen lock: see [biometricAuthAvailable] and
  /// [isDeviceLockSet] for those.
  ///
  /// Platform behavior:
  /// - **Android**: [SignatureType.mlDsa65] and [SignatureType.mlDsa87] need
  ///   Android 17+ and a TEE running KeyMint 5 or later. Every other type is
  ///   supported; [SignatureType.rsa3072] and [SignatureType.ecdsaP384] keys
  ///   are created in the TEE even on devices that have StrongBox.
  /// - **iOS/macOS**: every type needs a Secure Enclave, so none is supported
  ///   on a Mac without one (an Intel Mac with no T2 chip). The ML-DSA types
  ///   also need iOS 26+ / macOS 26+ and a Secure Enclave that can generate
  ///   them. [SignatureType.ecdsaP384] is never supported, because the Secure
  ///   Enclave only holds P-256 keys.
  /// - **Windows**: only [SignatureType.rsa]. [createKeys] still accepts
  ///   [SignatureType.ecdsa] there, but creates an RSA-2048 key for it, so
  ///   this returns `false`.
  ///
  /// [createKeys] fails with [BiometricError.notSupported] for a type this
  /// returns `false` for, and leaves any existing key for the alias in place.
  Future<bool> isSignatureTypeSupported(SignatureType type) async {
    return BiometricSignaturePlatform.instance.isSignatureTypeSupported(type);
  }
}

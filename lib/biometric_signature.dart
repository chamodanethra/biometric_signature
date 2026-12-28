import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/services.dart' show PlatformException;

import 'biometric_signature_platform_interface.dart';

export 'biometric_signature_platform_interface.dart'
    show
        AttestationMode,
        AuthenticationType,
        CreateKeysConfig,
        CreateSignatureConfig,
        DecryptConfig,
        DecryptionAlgorithm,
        KeyType,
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

/// Best-effort in-place zeroization of a mutable byte buffer.
///
/// Overwriting a [Uint8List] clears the caller's copy in memory, but cannot
/// remove copies created earlier by the platform channel, OS, or runtime GC.
/// Unmodifiable views cannot be overwritten in-place and are silently skipped
/// so calling this helper inside a `finally` block never masks a result or
/// exception.
void zeroizeBytes(Uint8List bytes) {
  if (bytes.isEmpty) {
    return;
  }
  try {
    bytes.fillRange(0, bytes.length, 0);
  } on UnsupportedError {
    // Unmodifiable views cannot be cleared in-place.
  }
}

/// High-level API for interacting with the Biometric Signature plugin.
class BiometricSignature {
  static const int _maxKeyAliasUtf8Bytes = 128;
  static const int _maxPayloadBytes = 16 * 1024 * 1024;
  static const int _maxHpkeInfoBytes = 65535;
  static const int _maxPromptCodeUnits = 512;
  static const int _maxAttestationChallengeBytes = 128;

  static final RegExp _unsafeAliasChars = RegExp(
    r'[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]',
    unicode: true,
  );

  // Prompts may contain the direction marks U+061C, U+200E and U+200F, which
  // belong in Arabic, Hebrew and Persian text: package:intl puts them in
  // amounts. They only place the punctuation next to them, while overrides,
  // embeddings and isolates can make a prompt read differently from its text.
  static final RegExp _unsafePromptChars = RegExp(
    r'[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]',
    unicode: true,
  );

  /// Validates [keyAlias] for any call that takes one.
  ///
  /// Returns `null` when valid, or an error message describing the violation.
  static String? _validateKeyAlias(String? keyAlias) {
    if (keyAlias == null) {
      return null;
    }
    if (keyAlias.isEmpty) {
      return 'keyAlias must not be empty; pass null for the default alias';
    }
    if (keyAlias.codeUnits.contains(0)) {
      return 'keyAlias must not contain NUL characters';
    }
    if (_exceedsMaxUtf8Bytes(keyAlias, _maxKeyAliasUtf8Bytes)) {
      return 'keyAlias must be at most 128 UTF-8 bytes';
    }
    return null;
  }

  /// Validates [keyAlias] as the name of a new key, which has stricter rules
  /// than using, inspecting or deleting a key: releases before 14.3.0 could
  /// create keys under names that break them.
  ///
  /// Returns `null` when valid, or an error message describing the violation.
  static String? _validateNewKeyAlias(String? keyAlias) {
    final error = _validateKeyAlias(keyAlias);
    if (error != null || keyAlias == null) {
      return error;
    }
    if (keyAlias.trim().isEmpty) {
      return 'keyAlias must not be whitespace-only';
    }
    if (_unsafeAliasChars.hasMatch(keyAlias)) {
      return 'keyAlias must not contain control or bidirectional override characters';
    }
    if (keyAlias.contains('/') ||
        keyAlias.contains('\\') ||
        keyAlias.contains('.')) {
      return 'keyAlias must not contain path separators or dots';
    }
    return null;
  }

  /// Validates an optional user-facing prompt string.
  static String? _validatePrompt(String? value, String fieldName) {
    if (value == null) {
      return null;
    }
    if (value.length > _maxPromptCodeUnits) {
      return '$fieldName must be at most $_maxPromptCodeUnits UTF-16 code units';
    }
    if (_unsafePromptChars.hasMatch(value)) {
      return '$fieldName must not contain control characters, line breaks or bidirectional overrides';
    }
    return null;
  }

  static String? _validatePrompts({
    String? promptMessage,
    String? subtitle,
    String? description,
    String? cancelButtonText,
    String? fallbackButtonText,
  }) {
    return _validatePrompt(promptMessage, 'promptMessage') ??
        _validatePrompt(subtitle, 'promptSubtitle') ??
        _validatePrompt(description, 'promptDescription') ??
        _validatePrompt(cancelButtonText, 'cancelButtonText') ??
        _validatePrompt(fallbackButtonText, 'fallbackButtonText');
  }

  static bool _exceedsMaxUtf8Bytes(String value, int maxBytes) {
    if (value.length > maxBytes) {
      return true;
    }
    if (value.length <= maxBytes ~/ 3) {
      return false;
    }
    return utf8.encode(value).length > maxBytes;
  }

  static String? _validateStringPayload(
    String payload, {
    required bool rejectWhitespaceOnly,
  }) {
    if (rejectWhitespaceOnly ? payload.trim().isEmpty : payload.isEmpty) {
      return 'Payload must not be empty';
    }
    if (_exceedsMaxUtf8Bytes(payload, _maxPayloadBytes)) {
      return 'Payload must be at most $_maxPayloadBytes UTF-8 bytes';
    }
    return null;
  }

  static String? _validateBytePayload(Uint8List payload) {
    if (payload.isEmpty) {
      return 'Payload must not be empty';
    }
    if (payload.length > _maxPayloadBytes) {
      return 'Payload must be at most $_maxPayloadBytes bytes';
    }
    return null;
  }

  // Older versions allowed empty and long aliases. Only use such an alias if
  // the device confirms that it already names a key. A long alias can be known
  // to the app even if the device no longer has an inventory entry for it.
  static Future<KeyInfo?> _legacyKeyInfo(
    String alias, {
    bool checkValidity = false,
    KeyFormat keyFormat = KeyFormat.base64,
  }) async {
    if (alias.contains('\u0000')) return null;
    final platform = BiometricSignaturePlatform.instance;
    // Windows previously mapped an empty string to the default key. Require
    // a distinct named entry before allowing an empty alias on any platform.
    if (alias.isEmpty && !(await platform.listKeyAliases()).contains('')) {
      return null;
    }
    final info = await platform.getKeyInfo(alias, checkValidity, keyFormat);
    return info.exists == true ? info : null;
  }

  // Signing and decryption report store errors in their result objects.
  static Future<({BiometricError code, String message})?> _legacyAliasError(
    String alias,
    String validationError,
  ) async {
    try {
      if (await _legacyKeyInfo(alias) != null) return null;
    } on PlatformException catch (error) {
      if (error.code != 'notAvailable') {
        throw PlatformException(
          code: error.code,
          message: 'Key metadata lookup failed',
        );
      }
      return (
        code: BiometricError.notAvailable,
        message: 'Key metadata unavailable'
      );
    }
    return (code: BiometricError.invalidInput, message: validationError);
  }

  Future<bool> _canRetireLegacyAlias(String alias) async {
    if (alias.contains('\u0000')) return false;
    if (alias.isNotEmpty && await _legacyKeyInfo(alias) != null) return true;
    // Interrupted deletion may leave a listed blob without a signer.
    // Its exact inventory entry is sufficient for a cleanup retry.
    return (await listKeyAliases()).contains(alias);
  }

  /// Creates a new biometric-protected key pair.
  ///
  /// [keyAlias] is an optional name for this key pair. Different aliases
  /// create independent key pairs, allowing apps to manage multiple keys
  /// (e.g., one for auth, one for payment signing). When null, the default
  /// alias is used. When non-null, it must be non-empty, not whitespace-only,
  /// contain no NUL/control/bidirectional override characters, contain no `/`,
  /// `\`, or `.`, and be at most 128 UTF-8 bytes; otherwise
  /// [BiometricError.invalidInput] is returned without prompting. A key from a
  /// release before 14.3.0 can have a name that breaks these rules. It keeps
  /// working, but can't be replaced under that name: rotate to a new one.
  /// [CreateKeysConfig.failIfExists] still reports such a key as
  /// [BiometricError.keyAlreadyExists].
  /// [config] contains platform-specific options. See [CreateKeysConfig] for
  /// available options and which platforms they apply to. When
  /// [CreateKeysConfig.attestationChallenge] is used (and
  /// [CreateKeysConfig.attestationMode] is not [AttestationMode.disabled]),
  /// it must be 1–128 bytes; at least 16 cryptographically random bytes are
  /// recommended.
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
    final aliasError = _validateNewKeyAlias(keyAlias);
    if (aliasError != null) {
      var failure = (code: BiometricError.invalidInput, message: aliasError);
      // An app that creates its key only if there is none must still find out
      // that there is one, whatever an earlier release allowed as its name.
      if (config?.failIfExists == true && _validateKeyAlias(keyAlias) == null) {
        failure = await _legacyAliasError(keyAlias!, aliasError) ??
            (
              code: BiometricError.keyAlreadyExists,
              message: 'A key with this alias already exists',
            );
      }
      return KeyCreationResult(code: failure.code, error: failure.message);
    }
    final promptError = _validatePrompts(
      promptMessage: promptMessage,
      subtitle: config?.promptSubtitle,
      description: config?.promptDescription,
      cancelButtonText: config?.cancelButtonText,
      fallbackButtonText: config?.fallbackButtonText,
    );
    if (promptError != null) {
      return KeyCreationResult(
        code: BiometricError.invalidInput,
        error: promptError,
      );
    }
    if (config?.keyTypes?.isEmpty == true) {
      return KeyCreationResult(
        code: BiometricError.invalidInput,
        error: 'keyTypes must name at least one key type',
      );
    }
    final attestationMode =
        config?.attestationMode ?? AttestationMode.enforceOnChallenge;
    final challenge = config?.attestationChallenge;
    if (attestationMode != AttestationMode.disabled &&
        challenge != null &&
        (challenge.isEmpty ||
            challenge.length > _maxAttestationChallengeBytes)) {
      return KeyCreationResult(
        code: BiometricError.invalidInput,
        error:
            'attestationChallenge must be 1-$_maxAttestationChallengeBytes bytes',
      );
    }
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
  /// An empty name, one with a NUL character or one over 128 UTF-8 bytes
  /// returns [BiometricError.invalidInput], unless it is the legacy alias of
  /// an existing key (see [listKeyAliases]).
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
    final promptError = _validatePrompts(
      promptMessage: promptMessage,
      subtitle: config?.promptSubtitle,
      description: config?.promptDescription,
      cancelButtonText: config?.cancelButtonText,
      fallbackButtonText: config?.fallbackButtonText,
    );
    if (promptError != null) {
      return SignatureResult(
        code: BiometricError.invalidInput,
        error: promptError,
      );
    }
    final payloadError =
        _validateStringPayload(payload, rejectWhitespaceOnly: false);
    if (payloadError != null) {
      return SignatureResult(
        code: BiometricError.invalidInput,
        error: payloadError,
      );
    }
    final aliasError = _validateKeyAlias(keyAlias);
    if (aliasError != null) {
      final failure = await _legacyAliasError(keyAlias!, aliasError);
      if (failure != null) {
        return SignatureResult(code: failure.code, error: failure.message);
      }
    }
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
  /// An empty name, one with a NUL character or one over 128 UTF-8 bytes
  /// returns [BiometricError.invalidInput], unless it is the legacy alias of
  /// an existing key (see [listKeyAliases]).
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
    final promptError = _validatePrompts(
      promptMessage: promptMessage,
      subtitle: config?.promptSubtitle,
      description: config?.promptDescription,
      cancelButtonText: config?.cancelButtonText,
      fallbackButtonText: config?.fallbackButtonText,
    );
    if (promptError != null) {
      return SignatureResult(
        code: BiometricError.invalidInput,
        error: promptError,
      );
    }
    final payloadError = _validateBytePayload(payload);
    if (payloadError != null) {
      return SignatureResult(
        code: BiometricError.invalidInput,
        error: payloadError,
      );
    }
    final aliasError = _validateKeyAlias(keyAlias);
    if (aliasError != null) {
      final failure = await _legacyAliasError(keyAlias!, aliasError);
      if (failure != null) {
        return SignatureResult(code: failure.code, error: failure.message);
      }
    }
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
  /// For sensitive secrets (such as data encryption keys, tokens, or payment
  /// data), prefer [decryptBytes] or [withDecryptedBytes]: Dart `String`
  /// instances are immutable and cannot be zeroized from heap memory.
  ///
  /// Note: Not supported on Windows.
  ///
  /// [payload] is the encrypted data. A payload that is empty, whitespace-only
  /// or can't be decoded as [payloadFormat] returns
  /// [BiometricError.invalidInput] without showing a prompt. Base64 uses the
  /// standard alphabet: spaces, tabs and line breaks are ignored, and any other
  /// character outside it makes the payload invalid.
  /// [keyAlias] specifies which key to decrypt with. Defaults to the default alias.
  /// An empty name, one with a NUL character or one over 128 UTF-8 bytes
  /// returns [BiometricError.invalidInput], unless it is the legacy alias of
  /// an existing key (see [listKeyAliases]).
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
    final promptError = _validatePrompts(
      promptMessage: promptMessage,
      subtitle: config?.promptSubtitle,
      description: config?.promptDescription,
      cancelButtonText: config?.cancelButtonText,
      fallbackButtonText: config?.fallbackButtonText,
    );
    if (promptError != null) {
      return DecryptResult(
        code: BiometricError.invalidInput,
        error: promptError,
      );
    }
    final payloadError =
        _validateStringPayload(payload, rejectWhitespaceOnly: true);
    if (payloadError != null) {
      return DecryptResult(
        code: BiometricError.invalidInput,
        error: payloadError,
      );
    }
    final info = config?.info;
    if (info != null && info.length > _maxHpkeInfoBytes) {
      return DecryptResult(
        code: BiometricError.invalidInput,
        error: 'info must be at most $_maxHpkeInfoBytes bytes',
      );
    }
    final aliasError = _validateKeyAlias(keyAlias);
    if (aliasError != null) {
      final failure = await _legacyAliasError(keyAlias!, aliasError);
      if (failure != null) {
        return DecryptResult(code: failure.code, error: failure.message);
      }
    }
    return BiometricSignaturePlatform.instance.decrypt(
      payload,
      keyAlias,
      payloadFormat,
      config,
      promptMessage,
    );
  }

  /// Decrypts data using biometric authentication and returns the plaintext
  /// as bytes.
  ///
  /// The same operation as [decrypt], with the same keys and prompts, but
  /// binary on both sides: [payload] is the ciphertext itself, and the
  /// plaintext comes back in [DecryptResult.decryptedBytes] whatever it
  /// contains. Use it for anything that isn't text, such as a data key:
  /// [decrypt] can only return plaintext that is valid UTF-8.
  ///
  /// Note: Not supported on Windows.
  ///
  /// [payload] is the encrypted data. An empty payload returns
  /// [BiometricError.invalidInput] without showing a prompt.
  /// [keyAlias] specifies which key to decrypt with. Defaults to the default alias.
  /// An empty name, one with a NUL character or one over 128 UTF-8 bytes
  /// returns [BiometricError.invalidInput], unless it is the legacy alias of
  /// an existing key (see [listKeyAliases]).
  /// [config] contains platform-specific options. See [DecryptConfig].
  /// [promptMessage] is the message shown during biometric authentication.
  ///
  /// The returned bytes are a copy the caller owns. Overwriting them after use
  /// with [zeroizeBytes] removes that copy, but not the ones made on the way.
  /// The platform's own reply is read-only and stays in memory until the
  /// runtime frees it: treat this as hygiene, not a guarantee.
  Future<DecryptResult> decryptBytes({
    required Uint8List payload,
    String? keyAlias,
    DecryptConfig? config,
    String? promptMessage,
  }) async {
    final promptError = _validatePrompts(
      promptMessage: promptMessage,
      subtitle: config?.promptSubtitle,
      description: config?.promptDescription,
      cancelButtonText: config?.cancelButtonText,
      fallbackButtonText: config?.fallbackButtonText,
    );
    if (promptError != null) {
      return DecryptResult(
        code: BiometricError.invalidInput,
        error: promptError,
      );
    }
    final payloadError = _validateBytePayload(payload);
    if (payloadError != null) {
      return DecryptResult(
        code: BiometricError.invalidInput,
        error: payloadError,
      );
    }
    final info = config?.info;
    if (info != null && info.length > _maxHpkeInfoBytes) {
      return DecryptResult(
        code: BiometricError.invalidInput,
        error: 'info must be at most $_maxHpkeInfoBytes bytes',
      );
    }
    final aliasError = _validateKeyAlias(keyAlias);
    if (aliasError != null) {
      final failure = await _legacyAliasError(keyAlias!, aliasError);
      if (failure != null) {
        return DecryptResult(code: failure.code, error: failure.message);
      }
    }
    final result = await BiometricSignaturePlatform.instance.decryptBytes(
      payload,
      keyAlias,
      config,
      promptMessage,
    );
    // The engine delivers replies as unmodifiable lists, which can't be
    // overwritten. Hand out a copy that can.
    final reply = result.decryptedBytes;
    if (reply != null) {
      result.decryptedBytes = Uint8List.fromList(reply);
    }
    return result;
  }

  /// Calls [decryptBytes], passes the result to [action], and overwrites
  /// [DecryptResult.decryptedBytes] with zeros once [action] finishes or
  /// throws.
  ///
  /// Do not retain references to [DecryptResult.decryptedBytes] after [action]
  /// completes; copy only what you need (and zeroize that copy too). This
  /// clears the copy [action] receives. It can't clear the platform's own
  /// reply or other runtime copies: treat it as hygiene, not a guarantee.
  Future<T> withDecryptedBytes<T>({
    required Uint8List payload,
    String? keyAlias,
    DecryptConfig? config,
    String? promptMessage,
    required FutureOr<T> Function(DecryptResult result) action,
  }) async {
    final result = await decryptBytes(
      payload: payload,
      keyAlias: keyAlias,
      config: config,
      promptMessage: promptMessage,
    );
    // DecryptResult is mutable. Keep the original buffer even if the
    // callback clears or replaces the field before it completes.
    final bytes = result.decryptedBytes;
    try {
      return await action(result);
    } finally {
      if (bytes != null) {
        zeroizeBytes(bytes);
      }
    }
  }

  /// The decryption algorithms [createKeys] can create a key for on this
  /// device. Never prompts, and leaves nothing behind.
  ///
  /// [algorithmsToCheck] limits the answer to those algorithms; without it
  /// every one is checked. Like [supportedKeyTypes], this is about the
  /// algorithms only, not about biometric enrollment or the screen lock.
  ///
  /// [DecryptionAlgorithm.xWing] keys protect what is sent to the device
  /// against a future quantum computer, but not every device can create
  /// one. You can ask first, or list both and let [createKeys] pick:
  ///
  /// ```dart
  /// final result = await biometricSignature.createKeys(
  ///   config: CreateKeysConfig(
  ///     keyTypes: [KeyType.ecdsaP256],
  ///     decryptionAlgorithms: [
  ///       DecryptionAlgorithm.xWing,
  ///       DecryptionAlgorithm.classical,
  ///     ],
  ///   ),
  /// );
  /// ```
  ///
  /// Send [KeyCreationResult.decryptionAlgorithm] to your server with the
  /// public key, so it knows how to encrypt.
  ///
  /// - Android always supports [DecryptionAlgorithm.classical].
  ///   [DecryptionAlgorithm.xWing] needs the opt-in native library.
  /// - Apple requires a Secure Enclave. X-Wing also needs the Data Protection
  ///   Keychain and a working CryptoKit or portable provider.
  /// - **Windows**: none. Windows Hello keys can't decrypt.
  Future<Set<DecryptionAlgorithm>> supportedDecryptionAlgorithms([
    Set<DecryptionAlgorithm>? algorithmsToCheck,
  ]) async {
    return BiometricSignaturePlatform.instance
        .supportedDecryptionAlgorithms(algorithmsToCheck);
  }

  /// Deletes biometric key material for a specific alias.
  ///
  /// [keyAlias] specifies which key to delete. When null, deletes the
  /// default alias only. Other aliases are not affected. An empty name, one
  /// with a NUL character or one over 128 UTF-8 bytes throws [ArgumentError],
  /// unless it is the legacy alias of an existing key (see [listKeyAliases]).
  ///
  /// Returns `true` if keys were deleted or no keys existed for a valid alias.
  Future<bool> deleteKeys({String? keyAlias}) async {
    final aliasError = _validateKeyAlias(keyAlias);
    if (aliasError != null) {
      try {
        if (!await _canRetireLegacyAlias(keyAlias!)) {
          throw ArgumentError.value(keyAlias, 'keyAlias', aliasError);
        }
      } on PlatformException catch (error) {
        if (error.code != 'notAvailable') rethrow;
        return false;
      }
    }
    return BiometricSignaturePlatform.instance.deleteKeys(keyAlias);
  }

  /// Deletes all biometric key material across all aliases.
  ///
  /// This is a destructive operation. Use [deleteKeys] with a specific
  /// alias for targeted deletion.
  ///
  /// Returns `true` if all keys were deleted. A failed attempt may delete
  /// some keys. Keep your records until you can confirm cleanup.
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
  /// Keys that older versions created under names [createKeys] now refuses
  /// can still be used, inspected and deleted. For an empty name or one over
  /// 128 UTF-8 bytes, the key store must confirm that the key exists. Empty
  /// aliases also require an explicit empty string in this list.
  /// Use `null` for the default key, including on Windows where an empty
  /// string used to select it. NUL characters are always rejected.
  ///
  /// On Android, an X-Wing alias can still be listed after losing its
  /// signer. Older digest-only remnants without an alias index cannot be
  /// enumerated. Use [deleteKeys] with the original alias if known.
  ///
  /// Temporary store errors can throw a `PlatformException` with code
  /// `notAvailable`. Retry before treating the inventory as empty.
  ///
  /// Windows Hello cannot enumerate keys. The plugin combines packaged app
  /// settings with registry markers for unpackaged apps and fallback writes.
  /// If those records are lost, only the default key is discovered.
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
  /// On Android, [BiometricAvailability.biometricHardware] also lists the
  /// hardware Android reports, including sensors limited to the lock screen.
  /// Check [BiometricAvailability.canAuthenticate] for prompt availability.
  Future<BiometricAvailability> biometricAuthAvailable({
    BiometricStrength biometricStrength = BiometricStrength.strong,
  }) async {
    return BiometricSignaturePlatform.instance
        .biometricAuthAvailableWithStrength(biometricStrength);
  }

  /// Gets detailed information about existing biometric keys.
  ///
  /// [keyAlias] specifies which key to query. Defaults to the default alias.
  /// An empty name, one with a NUL character or one over 128 UTF-8 bytes
  /// throws [ArgumentError], unless it is the legacy alias of an existing key
  /// (see [listKeyAliases]).
  /// [checkValidity] whether to verify key hasn't been invalidated.
  /// [keyFormat] output format for the public key.
  ///
  /// Returns a [KeyInfo] with key metadata. On Android and Apple a damaged
  /// X-Wing pair still occupies its alias and withholds public keys.
  /// On Android, a build without X-Wing support still reports the stored
  /// algorithm but withholds the decryption public key. Restore the provider
  /// before using this pair.
  ///
  /// A temporary store error can throw a `PlatformException` with code
  /// `notAvailable`. Retry before deciding to rotate or delete a key.
  Future<KeyInfo> getKeyInfo({
    String? keyAlias,
    bool checkValidity = false,
    KeyFormat keyFormat = KeyFormat.base64,
  }) async {
    final aliasError = _validateKeyAlias(keyAlias);
    if (aliasError != null) {
      final info = await _legacyKeyInfo(
        keyAlias!,
        checkValidity: checkValidity,
        keyFormat: keyFormat,
      );
      if (info == null) {
        throw ArgumentError.value(keyAlias, 'keyAlias', aliasError);
      }
      return info;
    }
    return BiometricSignaturePlatform.instance.getKeyInfo(
      keyAlias,
      checkValidity,
      keyFormat,
    );
  }

  /// Checks whether a hardware-backed signing key currently exists.
  ///
  /// [keyAlias] specifies which key to check. Defaults to the default alias.
  /// An empty name, one with a NUL character or one over 128 UTF-8 bytes
  /// throws [ArgumentError], unless it is the legacy alias of an existing key
  /// (see [listKeyAliases]).
  /// This is a convenience wrapper around [getKeyInfo]. A temporary store
  /// error can throw a `PlatformException` with code `notAvailable`. Retry
  /// before treating the key as missing.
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
  /// If it is blank, a default text is shown.
  ///
  /// [config] contains optional platform-specific configuration. See [SimplePromptConfig].
  ///
  /// Returns a [SimplePromptResult] indicating success or failure with error details.
  Future<SimplePromptResult> simplePrompt({
    required String promptMessage,
    SimplePromptConfig? config,
  }) async {
    final promptError = _validatePrompts(
      promptMessage: promptMessage,
      subtitle: config?.subtitle,
      description: config?.description,
      cancelButtonText: config?.cancelButtonText,
      fallbackButtonText: config?.fallbackButtonText,
    );
    if (promptError != null) {
      return SimplePromptResult(
        success: false,
        code: BiometricError.invalidInput,
        error: promptError,
      );
    }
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

  /// The key types [createKeys] can create on this device. Never prompts,
  /// and creates nothing that persists.
  ///
  /// [typesToCheck] limits the answer to those types; without it every one
  /// is checked. Checking fewer can be cheaper: on iOS and macOS the first
  /// ML-DSA check of a process generates a throwaway Secure Enclave key.
  ///
  /// Support for the newer types depends on the OS version and the device's
  /// secure hardware. Use this to show what a device offers; to simply get
  /// the best key it has, list your preferences in
  /// [CreateKeysConfig.keyTypes] and [createKeys] picks the first one that
  /// works:
  ///
  /// ```dart
  /// final supported = await biometricSignature.supportedKeyTypes();
  /// final hasPostQuantum = supported.contains(KeyType.mlDsa65);
  ///
  /// final result = await biometricSignature.createKeys(
  ///   config: CreateKeysConfig(
  ///     keyTypes: [KeyType.mlDsa65, KeyType.ecdsaP256, KeyType.rsa2048],
  ///   ),
  /// );
  /// // result.keyType says which one was created.
  /// ```
  ///
  /// This is about the algorithms only. It says nothing about biometric
  /// enrollment or the screen lock: see [biometricAuthAvailable] and
  /// [isDeviceLockSet] for those.
  ///
  /// Platform behavior:
  /// - **Android**: [KeyType.mlDsa65] and [KeyType.mlDsa87] need Android 17+
  ///   and a TEE running KeyMint 5 or later. Every other type is supported;
  ///   [KeyType.rsa3072] and [KeyType.ecdsaP384] keys are created in the TEE
  ///   even on devices that have StrongBox.
  /// - **iOS/macOS**: every type needs a Secure Enclave, so none is supported
  ///   on a Mac without one (an Intel Mac with no T2 chip). The ML-DSA types
  ///   also need iOS 26+ / macOS 26+ and a Secure Enclave that can generate
  ///   them. [KeyType.ecdsaP384] is never supported, because the Secure
  ///   Enclave only holds P-256 keys.
  /// - **Windows**: only [KeyType.rsa2048].
  ///
  /// [createKeys] fails with [BiometricError.notSupported] when none of the
  /// requested types is in this set, and leaves any existing key for the
  /// alias in place.
  Future<Set<KeyType>> supportedKeyTypes([Set<KeyType>? typesToCheck]) async {
    return BiometricSignaturePlatform.instance.supportedKeyTypes(typesToCheck);
  }
}

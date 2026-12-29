import 'dart:convert';

import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/crypto.dart';
import 'package:examples_shared/ui.dart';
import 'package:flutter/widgets.dart' show StringCharacters;

import '../models/sealed_item.dart';
import 'vault_key_manager.dart';

/// Result of [RevealService.reveal].
sealed class RevealOutcome {
  const RevealOutcome();
}

/// The secret, decrypted.
final class Revealed extends RevealOutcome {
  /// Creates the outcome.
  const Revealed({
    required this.plaintext,
    required this.authenticationType,
    required this.viaEnvelope,
  });

  /// The plaintext. It now lives in Dart memory until it is dropped and
  /// garbage-collected; Dart strings cannot be wiped.
  final String plaintext;

  /// How the user authenticated (see `describeAuthenticationType`).
  final AuthenticationType? authenticationType;

  /// Whether `decrypt()` returned an envelope data key that was then used
  /// in Dart.
  final bool viaEnvelope;
}

/// `decrypt()` returned an error code.
final class RevealFailed extends RevealOutcome {
  /// Creates the outcome.
  const RevealFailed({required this.code, this.message, this.health});

  /// The plugin's error code.
  final BiometricError code;

  /// The plugin's message.
  final String? message;

  /// `getKeyInfo(checkValidity: true)` after an unexpected failure, to tell
  /// a broken key from a broken ciphertext.
  final KeyHealth? health;

  /// The key is gone for good (invalidated or missing).
  bool get keyUnusable =>
      code == BiometricError.keyInvalidated ||
      code == BiometricError.keyNotFound ||
      health?.status == KeyHealthStatus.missing ||
      health?.status == KeyHealthStatus.invalidated;

  /// The key is fine, so the ciphertext itself could not be decrypted.
  bool get ciphertextRejected => health?.isHealthy == true;
}

/// `decrypt()` succeeded, but the envelope content failed its AES-GCM
/// integrity check: it was modified after sealing.
final class RevealIntegrityFailure extends RevealOutcome {
  /// Creates the outcome.
  const RevealIntegrityFailure(this.reason, this.authenticationType);

  /// What failed.
  final String reason;

  /// The (successful) authentication that unwrapped the data key.
  final AuthenticationType? authenticationType;
}

/// Decrypts vault items with the plugin — the cryptographic gate.
class RevealService {
  /// Creates the service.
  const RevealService(this.api, {this.alias = VaultKeyManager.alias});

  /// The plugin.
  final BiometricSignature api;

  /// Key alias.
  final String alias;

  /// Codes after which the key's health is checked with `getKeyInfo`.
  static const Set<BiometricError> _unexpected = {
    BiometricError.unknown,
    BiometricError.invalidInput,
  };

  static final RegExp _overrides = RegExp(r'[\u202a-\u202e\u2066-\u2069]');
  static final RegExp _controls = RegExp(r'[\x00-\x20\x7f-\x9f\u2028\u2029]+');
  static const int _maxPromptTitleLength = 100;

  /// [title] as it can appear in a prompt, or `null` if nothing is left.
  ///
  /// A title is whatever the user typed or pasted. The plugin refuses prompt
  /// text with line breaks, control characters or bidirectional overrides, and
  /// text of more than 512 UTF-16 code units: without this, such an item could
  /// not be opened.
  static String? titleForPrompt(String title) {
    final text =
        title.replaceAll(_overrides, '').replaceAll(_controls, ' ').trim();
    if (text.length <= _maxPromptTitleLength) return text.isEmpty ? null : text;
    final start = StringBuffer();
    for (final character in text.characters) {
      if (start.length + character.length > _maxPromptTitleLength) break;
      start.write(character);
    }
    return start.isEmpty ? null : '$start…';
  }

  /// Encodes the base64 [payload] as [format] expects.
  static String encodePayload(String payload, PayloadFormat format) =>
      switch (format) {
        PayloadFormat.hex => toHex(base64.decode(payload)),
        PayloadFormat.base64 || PayloadFormat.raw => payload,
      };

  /// Decrypts [item] (prompting for biometrics).
  ///
  /// [promptTitle] is shown in the prompt, cleaned up and shortened by
  /// [titleForPrompt]; pass `null` to keep the title out of the system
  /// dialog. [allowDeviceCredentials] should match how
  /// the key was created (Android only; iOS uses the key's own policy).
  /// [format] is how the payload is passed to `decrypt()`; an HPKE item
  /// goes to `decryptBytes()` as bytes instead.
  Future<RevealOutcome> reveal(
    SealedItem item, {
    PayloadFormat format = PayloadFormat.base64,
    bool allowDeviceCredentials = false,
    String? promptTitle,
  }) async {
    final hpke = item.format == SealFormat.hpke;
    final title = promptTitle == null ? null : titleForPrompt(promptTitle);
    // iOS/macOS show only this message.
    final promptMessage =
        title == null ? 'Reveal a vault item' : 'Reveal "$title"';
    // Android-only prompt texts and PIN fallback.
    final config = DecryptConfig(
      promptSubtitle: title ?? 'Secure Vault',
      promptDescription: switch (item.format) {
        SealFormat.envelope =>
          "Unwraps this item's data key with your vault key.",
        SealFormat.direct => 'Decrypts this item with your vault key.',
        SealFormat.hpke => 'Opens this item with your post-quantum vault key.',
      },
      cancelButtonText: 'Keep hidden',
      allowDeviceCredentials: allowDeviceCredentials,
      // What the item was sealed with: another info doesn't open it.
      info: hpke ? vaultHpkeInfo : null,
    );
    final result = hpke
        ? await api.decryptBytes(
            payload: base64.decode(item.devicePayloadBase64),
            keyAlias: alias,
            promptMessage: promptMessage,
            config: config,
          )
        : await api.decrypt(
            payload: encodePayload(item.devicePayloadBase64, format),
            payloadFormat: format,
            keyAlias: alias,
            promptMessage: promptMessage,
            config: config,
          );
    if (result.code != BiometricError.success ||
        (hpke ? result.decryptedBytes : result.decryptedData) == null) {
      final code = result.code ?? BiometricError.unknown;
      final health =
          _unexpected.contains(code) ? await probeKey(api, alias: alias) : null;
      return RevealFailed(code: code, message: result.error, health: health);
    }
    if (hpke) {
      // HPKE authenticated the whole payload, so these are the sealed bytes.
      try {
        return Revealed(
          plaintext: utf8.decode(result.decryptedBytes!),
          authenticationType: result.authenticationType,
          viaEnvelope: false,
        );
      } on FormatException {
        return RevealIntegrityFailure(
          'The item opened, but it does not hold text.',
          result.authenticationType,
        );
      }
    }
    final text = result.decryptedData!;
    if (item.format == SealFormat.direct) {
      return Revealed(
        plaintext: text,
        authenticationType: result.authenticationType,
        viaEnvelope: false,
      );
    }
    try {
      final bytes = openEnvelope(text, item.envelope!);
      return Revealed(
        plaintext: utf8.decode(bytes),
        authenticationType: result.authenticationType,
        viaEnvelope: true,
      );
    } on AesGcmAuthenticationException {
      return RevealIntegrityFailure(
        'The data key unwrapped correctly, but the AES-GCM tag of the '
        'content did not verify: the content was modified after sealing.',
        result.authenticationType,
      );
    } on FormatException catch (e) {
      return RevealIntegrityFailure(e.message, result.authenticationType);
    }
  }
}

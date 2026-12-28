import 'dart:typed_data';

import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/attestation.dart';
import 'package:examples_shared/crypto.dart';
import 'package:flutter/widgets.dart';

import 'controller_base.dart';
import 'key_alias.dart';
import 'result_fields.dart';

/// A short name for [type], as shown on the Device and Keys screens.
String keyTypeLabel(KeyType type) => switch (type) {
      KeyType.rsa2048 => 'RSA-2048',
      KeyType.ecdsaP256 => 'ECDSA P-256',
      KeyType.rsa3072 => 'RSA-3072',
      KeyType.ecdsaP384 => 'ECDSA P-384',
      KeyType.mlDsa65 => 'ML-DSA-65',
      KeyType.mlDsa87 => 'ML-DSA-87',
    };

/// A short name for [algorithm], as shown on the Device and Keys screens.
String decryptionAlgorithmLabel(DecryptionAlgorithm algorithm) =>
    switch (algorithm) {
      DecryptionAlgorithm.classical => 'Classical',
      DecryptionAlgorithm.xWing => 'X-Wing',
    };

/// Whether a key of [type] can decrypt classically: RSA keys do it
/// themselves and a P-256 key through ECIES; P-384 and ML-DSA keys only sign
/// (and decrypt only through an X-Wing key beside them).
bool keyTypeDecrypts(KeyType type) => switch (type) {
      KeyType.rsa2048 || KeyType.ecdsaP256 || KeyType.rsa3072 => true,
      KeyType.ecdsaP384 || KeyType.mlDsa65 || KeyType.mlDsa87 => false,
    };

/// What `createKeys` picks from its two preference lists on a device that
/// supports [supportedTypes] and [supportedAlgorithms]: the plugin's rule,
/// restated so the Keys screen can show the outcome before the call.
///
/// The key type decides first: the first of [keyTypes] the device supports
/// that can decrypt with one of [decryptionAlgorithms], with the first
/// algorithm that works for it. `null` if nothing can be created.
(KeyType, DecryptionAlgorithm?)? previewKeySelection({
  required List<KeyType> keyTypes,
  required List<DecryptionAlgorithm> decryptionAlgorithms,
  required Set<KeyType> supportedTypes,
  required Set<DecryptionAlgorithm> supportedAlgorithms,
}) {
  for (final type in keyTypes) {
    if (!supportedTypes.contains(type)) continue;
    if (decryptionAlgorithms.isEmpty) return (type, null);
    for (final algorithm in decryptionAlgorithms) {
      if (!supportedAlgorithms.contains(algorithm)) continue;
      final works = switch (algorithm) {
        DecryptionAlgorithm.xWing => true,
        DecryptionAlgorithm.classical => keyTypeDecrypts(type),
      };
      if (works) return (type, algorithm);
    }
  }
  return null;
}

/// Attestation challenge lengths offered on the Keys screen. 0 means no
/// challenge; 129 is one byte over the limit and returns `invalidInput`.
const List<int> attestationChallengeLengths = [0, 32, 128, 129];

/// Keys screen: `createKeys` with every argument.
class KeysController extends ExplorerController {
  /// Creates the controller.
  KeysController(super.state)
      : keyTypes = [
          state.capabilities.supportsEcKeys
              ? KeyType.ecdsaP256
              : KeyType.rsa2048,
        ];

  /// Operation id for [create].
  static const String createOp = 'createKeys';

  /// `CreateKeysConfig.keyTypes`, most preferred first.
  List<KeyType> keyTypes;

  /// `keyFormat`.
  KeyFormat keyFormat = KeyFormat.base64;

  /// `CreateKeysConfig.enforceBiometric`.
  bool enforceBiometric = false;

  /// `CreateKeysConfig.setInvalidatedByBiometricEnrollment`.
  bool setInvalidatedByBiometricEnrollment = true;

  /// `CreateKeysConfig.useDeviceCredentials`.
  bool useDeviceCredentials = false;

  /// `CreateKeysConfig.requireHardwareBacked`.
  bool requireHardwareBacked = false;

  /// `CreateKeysConfig.unlockedDeviceRequired`.
  bool unlockedDeviceRequired = false;

  /// `CreateKeysConfig.decryptionAlgorithms`, most preferred first. Empty
  /// asks for a key that signs.
  List<DecryptionAlgorithm> decryptionAlgorithms = [];

  /// What `createKeys` would pick for the current lists, from what the
  /// Device screen last learned about this device. `null` when nothing in
  /// the lists can be created; [selectionKnown] says whether the device has
  /// answered at all.
  (KeyType, DecryptionAlgorithm?)? get selectionPreview => previewKeySelection(
        keyTypes: keyTypes,
        decryptionAlgorithms: decryptionAlgorithms,
        supportedTypes: {
          for (final e in state.device.keyTypeSupport.entries)
            if (e.value && _eligible(e.key)) e.key,
        },
        supportedAlgorithms: {
          for (final e in state.device.decryptionAlgorithmSupport.entries)
            if (e.value) e.key,
        },
      );

  // Android can only confirm hardware backing during key creation.
  bool _eligible(KeyType type) {
    if (!requireHardwareBacked) return true;
    if (state.platform == DevicePlatform.windows) return false;
    return !state.platform.isApple ||
        (type != KeyType.rsa2048 && type != KeyType.rsa3072);
  }

  /// Whether the Device screen's support checks have run.
  bool get selectionKnown =>
      state.device.keyTypeSupport.isNotEmpty &&
      state.device.decryptionAlgorithmSupport.isNotEmpty;

  /// `CreateKeysConfig.failIfExists`.
  bool failIfExists = false;

  /// `CreateKeysConfig.requireAuthentication`.
  bool requireAuthentication = true;

  /// Length of the random attestation challenge (0 = none).
  int attestationLength = 0;

  /// `promptMessage`.
  final TextEditingController promptMessage =
      TextEditingController(text: 'Create a key for the Explorer');

  /// `CreateKeysConfig.promptSubtitle`.
  final TextEditingController promptSubtitle = TextEditingController();

  /// `CreateKeysConfig.promptDescription`.
  final TextEditingController promptDescription = TextEditingController();

  /// `CreateKeysConfig.cancelButtonText`.
  final TextEditingController cancelButtonText = TextEditingController();

  /// `CreateKeysConfig.fallbackButtonText`.
  final TextEditingController fallbackButtonText = TextEditingController();

  /// Last result.
  KeyCreationResult? result;

  /// Alias of [result].
  KeyAlias? resultAlias;

  /// Config sent for [result].
  CreateKeysConfig? resultConfig;

  /// Local inspection of [result]'s attestation chain.
  AttestationReport? report;

  /// Whether [report] is being computed.
  bool verifyingAttestation = false;

  /// Builds the config for the current form, with [challenge].
  CreateKeysConfig buildConfig({Uint8List? challenge}) => CreateKeysConfig(
        keyTypes: keyTypes,
        enforceBiometric: enforceBiometric,
        setInvalidatedByBiometricEnrollment:
            setInvalidatedByBiometricEnrollment,
        useDeviceCredentials: useDeviceCredentials,
        decryptionAlgorithms: decryptionAlgorithms,
        promptSubtitle: ExplorerController.optionalText(promptSubtitle),
        promptDescription: ExplorerController.optionalText(promptDescription),
        cancelButtonText: ExplorerController.optionalText(cancelButtonText),
        fallbackButtonText: ExplorerController.optionalText(fallbackButtonText),
        failIfExists: failIfExists,
        requireAuthentication: requireAuthentication,
        attestationChallenge: challenge,
        requireHardwareBacked: requireHardwareBacked,
        unlockedDeviceRequired: unlockedDeviceRequired,
      );

  /// Applies a preset combination of options.
  void applyPreset(KeyPreset preset) {
    update(() {
      final ec = state.capabilities.supportsEcKeys;
      requireAuthentication = true;
      decryptionAlgorithms = [];
      attestationLength = 0;
      final basic = ec ? KeyType.ecdsaP256 : KeyType.rsa2048;
      keyTypes = [basic];
      switch (preset) {
        case KeyPreset.biometricEc:
          break;
        case KeyPreset.ecWithDecryption:
          decryptionAlgorithms = [DecryptionAlgorithm.classical];
        case KeyPreset.rsaWithDecryption:
          keyTypes = [KeyType.rsa2048];
          decryptionAlgorithms = [DecryptionAlgorithm.classical];
        case KeyPreset.postQuantum:
          // Where the device can't create it, this demonstrates notSupported.
          keyTypes = [KeyType.mlDsa65];
        case KeyPreset.postQuantumDecryption:
          // Beside a P-256 signing key, which every device has. Likewise
          // notSupported where the device can't create an X-Wing key.
          decryptionAlgorithms = [DecryptionAlgorithm.xWing];
        case KeyPreset.bestAvailable:
          // Preference lists: the strongest signing key this device has,
          // with post-quantum decryption where it exists. Windows Hello keys
          // never decrypt, so nothing is asked for there.
          keyTypes = [
            KeyType.mlDsa87,
            KeyType.mlDsa65,
            KeyType.ecdsaP256,
            KeyType.rsa2048,
          ];
          if (state.capabilities.supportsDecrypt) {
            decryptionAlgorithms = [
              DecryptionAlgorithm.xWing,
              DecryptionAlgorithm.classical,
            ];
          }
        case KeyPreset.silentDeviceKey:
          requireAuthentication = false;
          state.selectAlias(KeyAlias.explorerSilent);
        case KeyPreset.attested:
          // Outside Android this demonstrates notSupported; Windows has no
          // attestation controls at all.
          attestationLength = state.platform == DevicePlatform.windows ? 0 : 32;
      }
    });
  }

  /// Calls `createKeys` for the selected alias and, when an attestation
  /// chain comes back, inspects it locally.
  Future<void> create() => run(createOp, () async {
        final alias = state.selectedAlias;
        final challenge = attestationLength == 0
            ? null
            : secureRandomBytes(attestationLength);
        final config = buildConfig(challenge: challenge);
        result = null;
        report = null;
        notifyListeners();
        final r = await api.createKeys(
          keyAlias: alias.value,
          config: config,
          keyFormat: keyFormat,
          promptMessage: ExplorerController.optionalText(promptMessage),
        );
        result = r;
        resultAlias = alias;
        resultConfig = config;
        state.noteCreateKeysResult(
          alias: alias,
          result: r,
          config: config,
          keyFormat: keyFormat,
        );
        final chain = r.attestationCertificateChain;
        final publicKey = r.publicKey;
        if (isSuccessCode(r.code) &&
            chain != null &&
            chain.isNotEmpty &&
            challenge != null &&
            publicKey != null) {
          verifyingAttestation = true;
          notifyListeners();
          try {
            report = await state.inspectAttestation(
              chain: chain,
              expectedChallenge: challenge,
              expectedPublicKey: publicKey,
            );
          } finally {
            verifyingAttestation = false;
          }
        }
      });

  @override
  void dispose() {
    promptMessage.dispose();
    promptSubtitle.dispose();
    promptDescription.dispose();
    cancelButtonText.dispose();
    fallbackButtonText.dispose();
    super.dispose();
  }
}

/// Option presets on the Keys screen.
enum KeyPreset {
  /// EC signing key that needs biometrics.
  biometricEc('Biometric EC'),

  /// EC key that can also decrypt (Android hybrid / Apple ECIES).
  ecWithDecryption('EC + decryption'),

  /// RSA key that signs and decrypts (OAEP).
  rsaWithDecryption('RSA + decryption'),

  /// ML-DSA-65 signing key (Android 17+, iOS 26+, macOS 26+).
  postQuantum('Post-quantum (ML-DSA-65)'),

  /// EC signing key with an X-Wing decryption key beside it.
  postQuantumDecryption('Post-quantum decryption (X-Wing)'),

  /// Preference lists: the best signing key and decryption the device has.
  bestAvailable('Best available'),

  /// Non-interactive device key (`requireAuthentication: false`).
  silentDeviceKey('Silent device key'),

  /// EC key with a 32-byte attestation challenge (Android).
  attested('Attested (Android)');

  const KeyPreset(this.label);

  /// Chip label.
  final String label;
}

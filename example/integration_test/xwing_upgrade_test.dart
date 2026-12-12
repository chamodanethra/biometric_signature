// Copy this file into the dev.2 checkout's example/integration_test. Run
// both stages with the same app identifier, device and Keychain entitlement.
//
// On dev.2 use --dart-define=XWING_UPGRADE_STAGE=prepare. Concatenate the
// numbered BSIG_XWING_CHUNK_ values in order (URL-safe base64 ciphertext).
// On the updated build use --dart-define=XWING_UPGRADE_STAGE=open and
// --dart-define=XWING_UPGRADE_PAYLOAD=<concatenated ciphertext>.
// On Android build the prepare APK with flutter build apk --debug -t
// integration_test/xwing_upgrade_test.dart, install and launch it, and
// collect its logcat output. flutter test would uninstall it on exit and
// remove the original Keystore entries. Use flutter test for the open stage.
//
// Optionally install a second Android APK without X-Wing between the two
// stages. Use XWING_UPGRADE_STAGE=disabled and the same payload to verify
// that the stored pair is preserved while its recipient key is withheld.
// The prepare stage never replaces an existing alias. The open stage
// removes only the test pair, after verifying both reads.
import 'dart:convert';

import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/crypto.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

const _stage = String.fromEnvironment('XWING_UPGRADE_STAGE');
const _payload = String.fromEnvironment('XWING_UPGRADE_PAYLOAD');
const _alias = 'biometric_signature_integration_xwing_dev2_upgrade';

Uint8List _info(String signer) =>
    Uint8List.fromList(utf8.encode('xwing-upgrade/v1/$_alias/$signer'));

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  final plugin = BiometricSignature();
  final plaintext = Uint8List.fromList([0, 255, 0, 42, 1]);

  testWidgets('X-Wing dev.2 upgrade $_stage', (_) async {
    if (_stage == 'prepare') {
      final created = await plugin.createKeys(
        keyAlias: _alias,
        config: CreateKeysConfig(
          keyTypes: const [KeyType.ecdsaP256],
          decryptionAlgorithms: const [DecryptionAlgorithm.xWing],
          requireAuthentication: false,
          failIfExists: true,
        ),
      );
      expect(created.code, BiometricError.success, reason: created.error);
      final key = ParsedPublicKey.parse(created.decryptingPublicKey!)
          as XWingPublicKeyInfo;
      final sealed = HpkeXWing.seal(key.rawKey, plaintext,
          info: _info(created.publicKey!));
      final encoded = base64Url.encode(sealed);
      const width = 192;
      for (var i = 0; i < encoded.length; i += width) {
        final index = (i ~/ width).toString().padLeft(3, '0');
        final end = (i + width).clamp(0, encoded.length);
        debugPrint('BSIG_XWING_CHUNK_$index=${encoded.substring(i, end)}');
      }
      return;
    }

    expect(_stage, anyOf('disabled', 'open'));
    expect(_payload, isNotEmpty);
    final sealed = base64Url.decode(_payload);
    expect(
        sealed, hasLength(HpkeXWing.minimumPayloadLength + plaintext.length));
    final before =
        await plugin.getKeyInfo(keyAlias: _alias, checkValidity: true);
    expect(before.exists, isTrue);
    expect(before.isValid, isTrue);
    expect(before.decryptionAlgorithm, DecryptionAlgorithm.xWing);
    if (_stage == 'disabled') {
      expect(await plugin.supportedDecryptionAlgorithms(),
          isNot(contains(DecryptionAlgorithm.xWing)));
      expect(before.publicKey, isNotEmpty);
      expect(before.decryptingPublicKey, isNull);
      final result = await plugin.decryptBytes(
        keyAlias: _alias,
        payload: sealed,
        config: DecryptConfig(info: _info(before.publicKey!)),
      );
      expect(result.code, BiometricError.notSupported, reason: result.error);
      return;
    }
    expect(before.decryptingPublicKey, isNotEmpty);
    expect(before.requiresAuthentication, isFalse);
    for (var read = 1; read <= 2; read++) {
      final result = await plugin.decryptBytes(
        keyAlias: _alias,
        payload: sealed,
        config: DecryptConfig(info: _info(before.publicKey!)),
      );
      expect(result.code, BiometricError.success,
          reason: 'Open $read failed: ${result.error}');
      expect(result.decryptedBytes, plaintext);
      final after =
          await plugin.getKeyInfo(keyAlias: _alias, checkValidity: true);
      expect(after.isValid, isTrue);
      expect(after.publicKey, before.publicKey);
      expect(after.decryptingPublicKey, before.decryptingPublicKey);
    }
    expect(await plugin.deleteKeys(keyAlias: _alias), isTrue);
    expect((await plugin.getKeyInfo(keyAlias: _alias)).exists, isFalse);
  }, skip: _stage.isEmpty);
}

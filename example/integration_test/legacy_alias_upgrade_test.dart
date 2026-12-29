// Copy this file to 14.2.0 and run with --dart-define=LEGACY_ALIAS_STAGE=prepare.
// Upgrade in place on the same disposable device, keeping the app ID, signing
// identity and key store, then run with --dart-define=LEGACY_ALIAS_STAGE=open.
// On Android install and launch a debug APK for prepare, as flutter test
// uninstalls the app and deletes its Keystore entries on exit.
import 'package:biometric_signature/biometric_signature.dart';
import 'package:biometric_signature/biometric_signature_platform_interface.dart'
    show BiometricSignaturePlatform;
import 'package:examples_shared/crypto.dart';
import 'package:examples_shared/ui.dart' show currentDevicePlatform;
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  const stage = String.fromEnvironment('LEGACY_ALIAS_STAGE');
  final plugin = BiometricSignature();

  for (final alias in ['legacy_alias_test'.padRight(129, 'x'), 'legacy.test']) {
    testWidgets('legacy alias upgrade $stage (${alias.length} bytes)',
        (_) async {
      if (stage == 'prepare') {
        // The 14.2.0 native plugin still accepted long names via Pigeon.
        final created = await BiometricSignaturePlatform.instance.createKeys(
          alias,
          CreateKeysConfig(
            keyTypes: [KeyType.rsa2048],
            decryptionAlgorithms: [DecryptionAlgorithm.classical],
            requireAuthentication: false,
            failIfExists: true,
          ),
          KeyFormat.base64,
          null,
        );
        expect(created.code, BiometricError.success, reason: created.error);
        return;
      }

      expect(stage, 'open');
      expect(await plugin.listKeyAliases(), contains(alias));
      expect((await plugin.createKeys(keyAlias: alias)).code,
          BiometricError.invalidInput);
      final existing = await plugin.createKeys(
        keyAlias: alias,
        config: CreateKeysConfig(failIfExists: true),
      );
      expect(existing.code, BiometricError.keyAlreadyExists,
          reason: existing.error);
      final info = await plugin.getKeyInfo(keyAlias: alias);
      expect(info.publicKey, isNotEmpty);
      final signed =
          await plugin.createSignature(keyAlias: alias, payload: 'challenge');
      expect(signed.code, BiometricError.success, reason: signed.error);
      expect(signed.publicKey, info.publicKey);
      final scheme = EncryptionTarget.resolve(
        platform: currentDevicePlatform(),
        keyType: info.keyType?.name,
        publicKey: info.publicKey,
        decryptionAlgorithm: info.decryptionAlgorithm?.name,
      );
      final opened = await plugin.decrypt(
        keyAlias: alias,
        payload: scheme.encryptToBase64('existing ciphertext'),
        payloadFormat: PayloadFormat.base64,
      );
      expect(opened.decryptedData, 'existing ciphertext', reason: opened.error);
      expect(await plugin.deleteKeys(keyAlias: alias), isTrue);
      expect(await plugin.listKeyAliases(), isNot(contains(alias)));
    }, skip: stage.isEmpty);
  }
}

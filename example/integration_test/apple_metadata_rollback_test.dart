// Run only on a disposable iOS simulator. Keep its keychain across all
// three installs. Copy this test into the 14.0.0 example for the middle run.
// Pass --dart-define=ISOLATED_KEYCHAIN=true and
// --dart-define=APPLE_ROLLBACK_STAGE=prepare (dev.3), rollback (14.0.0),
// then verify (dev.3). Repeat with --dart-define=NAMED_DEFAULT=true.
import 'package:biometric_signature/biometric_signature.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  const isolated = bool.fromEnvironment('ISOLATED_KEYCHAIN');
  const stage = String.fromEnvironment('APPLE_ROLLBACK_STAGE');
  const alias = bool.fromEnvironment('NAMED_DEFAULT') ? 'default' : null;
  final plugin = BiometricSignature();

  testWidgets('Apple metadata survives a rollback ($stage)', (_) async {
    if (stage == 'prepare' || stage == 'rollback') {
      final type = stage == 'prepare' ? KeyType.rsa2048 : KeyType.rsa3072;
      final created = await plugin.createKeys(
        keyAlias: alias,
        config: CreateKeysConfig(
          keyTypes: [type],
          requireAuthentication: false,
          failIfExists: stage == 'prepare',
        ),
      );
      expect(created.code, BiometricError.success, reason: created.error);
      expect(created.keyType, type);
      return;
    }
    expect(stage, 'verify');
    final info = await plugin.getKeyInfo(keyAlias: alias, checkValidity: true);
    expect(info.keyType, KeyType.rsa3072);
    expect(info.isValid, isTrue);
    expect(info.requiresAuthentication, isFalse);
    final signed =
        await plugin.createSignature(keyAlias: alias, payload: 'proof');
    expect(signed.code, BiometricError.success, reason: signed.error);
    expect(signed.publicKey, info.publicKey);
    expect(await plugin.deleteKeys(keyAlias: alias), isTrue);
    expect((await plugin.getKeyInfo(keyAlias: alias)).exists, isFalse);
  },
      skip: !isolated ||
          stage.isEmpty ||
          defaultTargetPlatform != TargetPlatform.iOS);
}

// Run on a disposable iOS simulator or signed Mac with an empty example app
// Keychain. The bulk deletion case is opt-in, since it covers every alias:
// flutter test integration_test/apple_key_lifecycle_test.dart -d <device> \
//   --dart-define=ISOLATED_KEYCHAIN=true
// On a device with enrolled biometrics, add --dart-define=BIOMETRIC=true to
// cover keys that need the user. No test here prompts.
import 'package:biometric_signature/biometric_signature.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  final plugin = BiometricSignature();
  final apple = defaultTargetPlatform == TargetPlatform.iOS ||
      defaultTargetPlatform == TargetPlatform.macOS;
  const isolated = bool.fromEnvironment('ISOLATED_KEYCHAIN');
  const biometric = bool.fromEnvironment('BIOMETRIC');
  const alias = 'apple_key_lifecycle_test';

  Future<KeyCreationResult> create(String? name, KeyType type,
          {bool requireAuthentication = false}) =>
      plugin.createKeys(
        keyAlias: name,
        config: CreateKeysConfig(
          keyTypes: [type],
          decryptionAlgorithms: const [DecryptionAlgorithm.xWing],
          requireAuthentication: requireAuthentication,
          failIfExists: true,
        ),
      );

  group('Apple X-Wing key lifecycle', () {
    late Set<KeyType> types;
    final owned = <String?>{};

    setUpAll(() async {
      types = await plugin.supportedKeyTypes();
      expect(await plugin.supportedDecryptionAlgorithms(),
          contains(DecryptionAlgorithm.xWing),
          reason: 'Run on a supported, entitled X-Wing build');
    });
    tearDown(() async {
      for (final name in owned) {
        expect(await plugin.deleteKeys(keyAlias: name), isTrue);
      }
      owned.clear();
    });

    Future<KeyCreationResult> add(String? name, KeyType type,
        {bool requireAuthentication = false}) async {
      final result = await create(name, type,
          requireAuthentication: requireAuthentication);
      expect(result.code, BiometricError.success, reason: result.error);
      owned.add(name);
      return result;
    }

    testWidgets('literal default and the unnamed alias remain independent',
        (_) async {
      final unnamed = await add(null, KeyType.rsa2048);
      final named = await add('default', KeyType.rsa2048);
      expect(named.publicKey, isNot(unnamed.publicKey));
      expect((await plugin.getKeyInfo()).publicKey, unnamed.publicKey);
      expect(await plugin.deleteKeys(keyAlias: 'default'), isTrue);
      owned.remove('default');
      final remaining = await plugin.getKeyInfo(checkValidity: true);
      expect(remaining.requiresAuthentication, isFalse);
      expect(remaining.isValid, isTrue);
      expect(remaining.publicKey, unnamed.publicKey);
      expect(remaining.decryptingPublicKey, unnamed.decryptingPublicKey);
      final signed = await plugin.createSignature(payload: 'proof');
      expect(signed.code, BiometricError.success, reason: signed.error);
      expect(signed.publicKey, unnamed.publicKey);
      expect(signed.authenticationType, AuthenticationType.unknown);
    });

    testWidgets('the two default names can have different access policies',
        (_) async {
      await add(null, KeyType.ecdsaP256);
      final protected = await plugin.createKeys(
        keyAlias: 'default',
        config: CreateKeysConfig(
          keyTypes: [KeyType.ecdsaP256],
          decryptionAlgorithms: [DecryptionAlgorithm.xWing],
          failIfExists: true,
          requireAuthentication: true,
          useDeviceCredentials: true,
        ),
      );
      expect(protected.code, BiometricError.success, reason: protected.error);
      owned.add('default');
      final named = await plugin.getKeyInfo(keyAlias: 'default');
      expect(named.requiresAuthentication, isTrue);
      expect(named.allowsDeviceCredentials, isTrue);
      expect(named.invalidatedByBiometricEnrollment, isFalse);
      final unnamed = await plugin.getKeyInfo();
      expect(unnamed.requiresAuthentication, isFalse);
      expect(unnamed.allowsDeviceCredentials, isNull);
    }, skip: !biometric);

    testWidgets('a key survives a createKeys call that needs biometrics',
        (_) async {
      final availability = await plugin.biometricAuthAvailable();
      if (availability.canAuthenticate ?? false) {
        markTestSkipped('Biometrics are available');
        return;
      }
      final original = await add(alias, KeyType.ecdsaP256);
      for (final type in [KeyType.ecdsaP256, KeyType.rsa2048]) {
        // By default a key is bound to the enrolled biometrics, so it can't
        // be created without them.
        final refused = await plugin.createKeys(
          keyAlias: alias,
          config: CreateKeysConfig(keyTypes: [type]),
        );
        expect(
            refused.code,
            anyOf(BiometricError.notEnrolled, BiometricError.passcodeNotSet,
                BiometricError.notAvailable, BiometricError.lockedOut),
            reason: refused.error);
        final info =
            await plugin.getKeyInfo(keyAlias: alias, checkValidity: true);
        expect(info.exists, isTrue);
        expect(info.isValid, isTrue);
        expect(info.publicKey, original.publicKey);
        expect(info.decryptingPublicKey, original.decryptingPublicKey);
      }
      final signed =
          await plugin.createSignature(keyAlias: alias, payload: 'proof');
      expect(signed.code, BiometricError.success, reason: signed.error);
      expect(signed.publicKey, original.publicKey);
    });

    testWidgets('bulk deletion removes every alias on both keychains',
        (_) async {
      expect(await plugin.listKeyAliases(), isEmpty);
      final type =
          types.contains(KeyType.mlDsa65) ? KeyType.mlDsa65 : KeyType.ecdsaP256;
      for (final name in [alias, '$alias-2', '$alias-3']) {
        await add(name, type);
      }
      if (biometric) {
        // One seed that needs the user used to fail the whole inventory.
        await add('$alias-protected', type, requireAuthentication: true);
      }
      expect(await plugin.listKeyAliases(), unorderedEquals(owned));
      expect(await plugin.deleteAllKeys(), isTrue);
      expect(await plugin.listKeyAliases(), isEmpty);
      for (final name in owned) {
        expect((await plugin.getKeyInfo(keyAlias: name)).exists, isFalse);
      }
      expect(await plugin.deleteAllKeys(), isTrue);
    }, skip: !isolated);
  }, skip: !apple);
}

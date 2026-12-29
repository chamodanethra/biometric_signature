import 'dart:convert';

import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/crypto.dart';
import 'package:examples_shared/testing.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:secure_vault_example/client/provisioning_client.dart';
import 'package:secure_vault_example/client/reveal_service.dart';
import 'package:secure_vault_example/client/vault_controller.dart';
import 'package:secure_vault_example/client/vault_key_manager.dart';
import 'package:secure_vault_example/models/sealed_item.dart';
import 'package:secure_vault_example/models/vault_key_record.dart';

import 'support/test_device.dart';

void main() {
  restorePluginPlatformAfterEachTest();

  final cases = [
    (DevicePlatform.android, VaultKeyChoice.ec, 'ECIES (Android hybrid)'),
    (DevicePlatform.android, VaultKeyChoice.rsa, 'RSA-OAEP (Android keystore)'),
    (DevicePlatform.ios, VaultKeyChoice.ec, 'ECIES (Apple Secure Enclave)'),
    (DevicePlatform.ios, VaultKeyChoice.rsa, 'RSA-OAEP (Apple)'),
    (DevicePlatform.macos, VaultKeyChoice.ec, 'ECIES (Apple Secure Enclave)'),
    (DevicePlatform.android, VaultKeyChoice.xWing, 'HPKE (X-Wing)'),
    (DevicePlatform.ios, VaultKeyChoice.xWing, 'HPKE (X-Wing)'),
    (DevicePlatform.macos, VaultKeyChoice.xWing, 'HPKE (X-Wing)'),
  ];

  for (final (platform, choice, label) in cases) {
    final xWing = choice == VaultKeyChoice.xWing;
    group('${platform.label} ${choice.name}', () {
      test('server seals, device stores ciphertext, decrypt reveals', () async {
        final d = await TestDevice.start(platform);
        expect(d.controller.phase, VaultPhase.setup);
        final provisioned = await d.provision(choice);
        expect(d.controller.phase, VaultPhase.ready);
        expect(provisioned.scheme.label, label);

        // The scheme follows the platform and key, with exact parameters.
        switch (provisioned.scheme) {
          case EciesScheme(:final variant):
            expect(choice, VaultKeyChoice.ec);
            expect(
                variant,
                platform == DevicePlatform.android
                    ? EciesVariant.android
                    : EciesVariant.apple);
          case RsaOaepScheme(:final mgf1):
            expect(choice, VaultKeyChoice.rsa);
            expect(
                mgf1,
                platform == DevicePlatform.android
                    ? RsaOaepMgf1.sha1
                    : RsaOaepMgf1.sha256);
          case HpkeXWingScheme(:final info):
            expect(choice, VaultKeyChoice.xWing);
            // Every item is bound to the vault's purpose.
            expect(info, vaultHpkeInfo);
          case UnsupportedScheme(:final reason):
            fail('Unexpected unsupported scheme: $reason');
        }

        // createKeys was called with the vault alias and flags.
        final create = d.fake.calls.firstWhere((c) => c.method == 'createKeys');
        expect(create.keyAlias, 'vault');
        final config = create.arguments['config']! as CreateKeysConfig;
        // One entry in each list: the user chose, so nothing else may be
        // created in its place.
        expect(config.keyTypes, [
          choice == VaultKeyChoice.rsa ? KeyType.rsa2048 : KeyType.ecdsaP256,
        ]);
        expect(config.decryptionAlgorithms, [
          xWing ? DecryptionAlgorithm.xWing : DecryptionAlgorithm.classical,
        ]);
        // Only an X-Wing key is confirmed with a signature, once.
        expect(d.callCount('createSignature'), xWing ? 1 : 0);
        expect(config.setInvalidatedByBiometricEnrollment, isTrue);
        expect(config.failIfExists, isTrue);
        expect(config.useDeviceCredentials, isFalse);
        expect(config.promptSubtitle, isNotEmpty);

        final record = d.controller.record!;
        final hybrid = xWing ||
            (platform == DevicePlatform.android && choice == VaultKeyChoice.ec);
        expect(record.choice, choice);
        expect(record.isHybridMode, hybrid);
        expect(record.decryptingPublicKey != null, hybrid);

        // The server registered the same key the device computed.
        final devices = await d.services.server.devices();
        expect(devices.single.keyFingerprint, record.encryptionKeyFingerprint);

        final secrets = await d.services.server.secrets();
        final items = d.services.repository.items;
        expect(items, hasLength(secrets.length));
        if (xWing) {
          expect(items.map((i) => i.format), everyElement(SealFormat.hpke),
              reason: 'HPKE takes any length');
        } else {
          expect(
              items.where((i) => i.format == SealFormat.envelope), hasLength(1),
              reason: 'the recovery codes exceed 190 bytes');
        }

        for (final secret in secrets) {
          final item = d.services.repository.byId('server-${secret.id}')!;
          expect(item.recipientKey, record.encryptionKeyFingerprint);
          // Only ciphertext is stored on the device.
          expect(jsonEncode(item.toJson()), isNot(contains(secret.value)));
          for (final format in [PayloadFormat.base64, PayloadFormat.hex]) {
            final outcome = await d.controller.reveal(item, format: format);
            expect(outcome, isA<Revealed>());
            outcome as Revealed;
            expect(outcome.plaintext, secret.value);
            expect(outcome.viaEnvelope, item.format == SealFormat.envelope);
            expect(outcome.authenticationType, AuthenticationType.biometric);
          }
        }

        // An X-Wing vault opens bytes; the others decrypt text.
        expect(d.callCount(xWing ? 'decrypt' : 'decryptBytes'), 0);
        final decrypt = d.fake.calls
            .lastWhere((c) => c.method == (xWing ? 'decryptBytes' : 'decrypt'));
        expect(decrypt.keyAlias, 'vault');
        expect(decrypt.arguments['payloadFormat'],
            xWing ? isNull : PayloadFormat.hex);
        expect(decrypt.arguments['promptMessage'], contains('Reveal'));
        final decryptConfig = decrypt.arguments['config']! as DecryptConfig;
        expect(decryptConfig.promptSubtitle, isNotEmpty);
        expect(decryptConfig.cancelButtonText, 'Keep hidden');
        expect(decryptConfig.allowDeviceCredentials, isFalse);
        expect(decryptConfig.info, xWing ? vaultHpkeInfo : isNull);
      });

      test('notes silently check the current key before public-key sealing',
          () async {
        final d = await TestDevice.start(platform);
        await d.provision(choice);
        final callsBefore = d.fake.calls.length;

        final short = await d.controller.addNote(title: 'PIN', body: '4321');
        final longBody = '${'long note ' * 40}— ünïcødé ✓';
        final long = await d.controller.addNote(title: 'Essay', body: longBody);

        final checks = d.fake.calls.skip(callsBefore);
        expect(checks.map((c) => c.method), [
          for (var i = 0; i < 2; i++) ...[
            'getKeyInfo',
            if (xWing) 'supportedDecryptionAlgorithms',
          ],
        ]);
        for (final probe in checks.where((c) => c.method == 'getKeyInfo')) {
          expect(probe.arguments['checkValidity'], isTrue);
        }
        if (xWing) {
          expect(short.format, SealFormat.hpke);
          expect(long.format, SealFormat.hpke);
        } else {
          expect(short.format, SealFormat.direct);
          expect(long.format, SealFormat.envelope);
          expect(
              long.envelope!.toJson()['ciphertext'], isNot(contains('long')));
        }

        final a = await d.controller.reveal(short) as Revealed;
        final b = await d.controller.reveal(long) as Revealed;
        expect(a.plaintext, '4321');
        expect(b.plaintext, longBody);
        expect(b.viaEnvelope, !xWing);
      });
    });
  }

  test('an item opens whatever its title contains', () async {
    final d = await TestDevice.start(DevicePlatform.android);
    await d.provision(VaultKeyChoice.ec);
    final family = '\u{1f468}\u200d\u{1f469}\u200d\u{1f467}';
    final titles = <String, String?>{
      'Wi-Fi': 'Wi-Fi',
      // A phone number copied from a contact, wrapped in an embedding.
      '\u202a+94 11 234 5678\u202c': '+94 11 234 5678',
      // The marks in ordinary Hebrew or Arabic text stay.
      '\u05e9\u05dc\u05d5\u05dd\u200f!': '\u05e9\u05dc\u05d5\u05dd\u200f!',
      'Two\r\nlines\u2028pasted\tin': 'Two lines pasted in',
      'A' * 600: '${'A' * 100}…',
      // Never cut inside a character: 12 of these are 96 code units.
      family * 80: '${family * 12}…',
      '\u202e\u2066\n': null,
    };
    for (final MapEntry(key: title, value: shown) in titles.entries) {
      final item = await d.controller.addNote(title: title, body: 'secret');
      final outcome = await d.controller.reveal(item);
      expect(outcome, isA<Revealed>(), reason: title);
      expect((outcome as Revealed).plaintext, 'secret');
      final call = d.fake.calls.lastWhere((c) => c.method == 'decrypt');
      expect(call.arguments['promptMessage'],
          shown == null ? 'Reveal a vault item' : 'Reveal "$shown"');
      expect((call.arguments['config']! as DecryptConfig).promptSubtitle,
          shown ?? 'Secure Vault');
    }
  });

  test('useDeviceCredentials is passed to createKeys and every decrypt',
      () async {
    final d = await TestDevice.start(DevicePlatform.android);
    await d.provision(VaultKeyChoice.ec, useDeviceCredentials: true);
    final config = d.fake.calls
        .firstWhere((c) => c.method == 'createKeys')
        .arguments['config']! as CreateKeysConfig;
    expect(config.useDeviceCredentials, isTrue);
    d.fake.authenticationTypeToReport = AuthenticationType.credential;
    final item = d.services.repository.items.first;
    final outcome = await d.controller.reveal(item) as Revealed;
    expect(outcome.authenticationType, AuthenticationType.credential);
    final decryptConfig = d.fake.calls
        .lastWhere((c) => c.method == 'decrypt')
        .arguments['config']! as DecryptConfig;
    expect(decryptConfig.allowDeviceCredentials, isTrue);
  });

  test('user cancel is reported, not treated as a broken key', () async {
    final d = await TestDevice.start(DevicePlatform.ios);
    await d.provision(VaultKeyChoice.ec);
    d.fake.enqueueResult(FakeOperation.decrypt, BiometricError.userCanceled);
    final outcome =
        await d.controller.reveal(d.services.repository.items.first);
    expect(outcome, isA<RevealFailed>());
    outcome as RevealFailed;
    expect(outcome.code, BiometricError.userCanceled);
    expect(outcome.health, isNull);
    expect(d.controller.keyState, VaultKeyState.healthy);
  });

  test('Android: the server refuses an RSA key that only signs', () async {
    final d = await TestDevice.start(DevicePlatform.android);
    // An RSA key the vault did not create: without decryptionAlgorithms it
    // only signs, and its public key doesn't show that. The server goes by
    // what the device reports, and seals nothing to a key that can't open
    // it.
    final created = await d.services.api.createKeys(
      keyAlias: 'vault',
      config: CreateKeysConfig(keyTypes: [KeyType.rsa2048]),
    );
    expect(created.code, BiometricError.success, reason: created.error);
    expect(created.decryptionAlgorithm, isNull);
    final response = await d.services.client.register(
      deviceId: d.services.repository.deviceId,
      platform: DevicePlatform.android,
      choice: VaultKeyChoice.rsa,
      key: VaultKeyManager.materialFromCreation(created),
    );
    expect(response, isA<RegistrationRejected>());
    expect((response as RegistrationRejected).reason, contains('signing-only'));
    expect(await d.services.server.devices(), isEmpty);
  });

  test(
      'Windows: no vault key is created, the server refuses a Windows key, '
      'and decrypt is notAvailable', () async {
    final d = await TestDevice.start(DevicePlatform.windows);
    expect(d.controller.phase, VaultPhase.setup);
    expect(d.controller.capabilities.supportsDecrypt, isFalse);

    // A vault key has to decrypt and Windows Hello keys only sign, so
    // createKeys creates nothing, rather than a key that can't open the
    // vault (or, as before version 14, an RSA key for an EC request).
    for (final choice in VaultKeyChoice.values) {
      final outcome = await d.controller
          .provision(choice: choice, useDeviceCredentials: false);
      expect(outcome, isA<KeyCreationFailed>(), reason: choice.name);
      expect((outcome as KeyCreationFailed).code, BiometricError.notSupported);
    }
    expect(d.fake.keyFor('vault'), isNull);
    expect(d.controller.phase, VaultPhase.setup);

    // A client that registers a Windows signing key regardless is refused
    // by the server, which resolves the scheme itself.
    final created = await d.services.api.createKeys(
      keyAlias: 'vault',
      config: CreateKeysConfig(keyTypes: [KeyType.rsa2048]),
    );
    expect(created.code, BiometricError.success, reason: created.error);
    expect(created.decryptionAlgorithm, isNull);
    final response = await d.services.client.register(
      deviceId: d.services.repository.deviceId,
      platform: DevicePlatform.windows,
      choice: VaultKeyChoice.rsa,
      key: VaultKeyManager.materialFromCreation(created),
    );
    expect(response, isA<RegistrationRejected>());
    expect((response as RegistrationRejected).reason, contains('notAvailable'));
    expect(await d.services.server.devices(), isEmpty);

    // Even an item sealed for this device could not be revealed.
    final otherKey = SoftwareEcKeyPair.generate();
    final item = SealedItem.seal(
      id: 'x',
      title: 'x',
      origin: ItemOrigin.shared,
      scheme: EciesScheme(EciesVariant.apple, otherKey.spki),
      plaintext: 'secret',
      createdAt: DateTime.utc(2026),
    );
    final reveal = await d.controller.reveals.reveal(item);
    expect(reveal, isA<RevealFailed>());
    expect((reveal as RevealFailed).code, BiometricError.notAvailable);
  });

  test('preflight: no screen lock → passcodeNotSet', () async {
    final d = TestDevice(DevicePlatform.android);
    d.fake.deviceLockSet = false;
    d.use();
    await d.controller.start();
    final preflight = await d.controller.preflight();
    expect(preflight.blocker, BiometricError.passcodeNotSet);
    final outcome = await d.controller
        .provision(choice: VaultKeyChoice.ec, useDeviceCredentials: false);
    expect(outcome, isA<KeyCreationFailed>());
    expect((outcome as KeyCreationFailed).code, BiometricError.passcodeNotSet);
  });

  test('preflight: no biometrics enrolled → notEnrolled', () async {
    final d = TestDevice(DevicePlatform.ios);
    d.fake.availability = BiometricAvailability(
      canAuthenticate: false,
      hasEnrolledBiometrics: false,
      availableBiometrics: const [],
    );
    d.use();
    await d.controller.start();
    expect(
        (await d.controller.preflight()).blocker, BiometricError.notEnrolled);
  });

  test('a key that survived a reinstall: keyAlreadyExists, then register it',
      () async {
    final d = TestDevice(DevicePlatform.ios);
    d.use();
    // The keychain kept a key; the app data is gone.
    await d.services.api.createKeys(
      keyAlias: 'vault',
      config: CreateKeysConfig(keyTypes: [KeyType.ecdsaP256]),
    );
    await d.controller.start();
    expect(d.controller.phase, VaultPhase.setup);
    expect(d.controller.existingKeyOnDevice, isTrue);

    final first = await d.controller
        .provision(choice: VaultKeyChoice.ec, useDeviceCredentials: false);
    expect(first, isA<KeyCreationFailed>());
    expect((first as KeyCreationFailed).code, BiometricError.keyAlreadyExists);

    final existing = d.fake.keyFor('vault')!.signingSpki;
    final second =
        await d.controller.registerExistingKey(useDeviceCredentials: false);
    expect(second, isA<Provisioned>());
    expect(d.controller.phase, VaultPhase.ready);
    // failIfExists kept the original key.
    expect(d.fake.keyFor('vault')!.signingSpki, existing);
    final item = d.services.repository.items.first;
    expect(await d.controller.reveal(item), isA<Revealed>());
  });
}

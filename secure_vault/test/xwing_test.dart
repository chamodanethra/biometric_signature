import 'dart:convert';
import 'dart:typed_data';

import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/crypto.dart';
import 'package:examples_shared/testing.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:secure_vault_example/client/provisioning_client.dart';
import 'package:secure_vault_example/client/reveal_service.dart';
import 'package:secure_vault_example/client/vault_controller.dart';
import 'package:secure_vault_example/client/vault_key_manager.dart';
import 'package:secure_vault_example/models/key_binding.dart';
import 'package:secure_vault_example/models/sealed_item.dart';
import 'package:secure_vault_example/models/vault_key_record.dart';

import 'support/test_device.dart';

/// What only the post-quantum vault key does: the key binding at
/// registration, the refusal to go back to a classical key, and moving an
/// existing vault over.
void main() {
  restorePluginPlatformAfterEachTest();

  /// Creates an X-Wing vault key on [d] without registering it.
  Future<KeyMaterial> createUnregistered(TestDevice d) async {
    d.use();
    final created = await d.controller.keys
        .create(choice: VaultKeyChoice.xWing, useDeviceCredentials: false);
    expect(created.code, BiometricError.success, reason: created.error);
    return VaultKeyManager.materialFromCreation(created);
  }

  Future<RegisterResponse> register(TestDevice d, KeyMaterial key,
          {String? signature}) =>
      d.services.client.register(
        deviceId: d.services.repository.deviceId,
        platform: d.platform,
        choice: VaultKeyChoice.xWing,
        key: key,
        keyBindingSignature: signature,
      );

  group('key binding', () {
    test('the server only registers an X-Wing key its signing key signed for',
        () async {
      final d = await TestDevice.start(DevicePlatform.android);
      final key = await createUnregistered(d);
      final deviceId = d.services.repository.deviceId;

      // No signature at all.
      final unsigned = await register(d, key);
      expect(unsigned, isA<RegistrationRejected>());
      expect((unsigned as RegistrationRejected).error, 'unbound_key');

      // A signature over another device's statement.
      final elsewhere = await d.services.api.createSignature(
        keyAlias: 'vault',
        payload: vaultKeyBindingStatementFor(
          deviceId: 'someone-else',
          publicKey: key.publicKey,
          decryptingPublicKey: key.decryptingPublicKey,
        )!,
      );
      final replayed = await register(d, key, signature: elsewhere.signature);
      expect((replayed as RegistrationRejected).error, 'unbound_key');

      // The right statement, signed by a key that isn't the registered one.
      final statement = vaultKeyBindingStatementFor(
        deviceId: deviceId,
        publicKey: key.publicKey,
        decryptingPublicKey: key.decryptingPublicKey,
      )!;
      final stranger = SoftwareEcKeyPair.generate();
      final forged = await register(d, key,
          signature: base64.encode(stranger.sign(utf8.encode(statement))));
      expect((forged as RegistrationRejected).error, 'unbound_key');

      // An attacker's decryption key in place of the device's: the device's
      // signature doesn't cover it.
      final mine = await d.services.api
          .createSignature(keyAlias: 'vault', payload: statement);
      final swapped = KeyMaterial(
        keyType: key.keyType,
        publicKey: key.publicKey,
        decryptingPublicKey: SoftwareXWingKeyPair.generate().publicKey.base64,
        decryptionAlgorithm: key.decryptionAlgorithm,
        isHybridMode: key.isHybridMode,
      );
      final substituted = await register(d, swapped, signature: mine.signature);
      expect((substituted as RegistrationRejected).error, 'unbound_key');
      expect(await d.services.server.devices(), isEmpty);

      // The device's own statement and signature.
      final accepted = await register(d, key, signature: mine.signature);
      expect(accepted, isA<Registered>());
      expect((accepted as Registered).schemeLabel, 'HPKE (X-Wing)');
    });

    test('a cancelled confirmation registers nothing; confirming again does',
        () async {
      final d = await TestDevice.start(DevicePlatform.ios);
      d.fake.enqueueResult(FakeOperation.sign, BiometricError.userCanceled);
      final outcome = await d.controller
          .provision(choice: VaultKeyChoice.xWing, useDeviceCredentials: false);
      expect(outcome, isA<KeyBindingFailed>());
      expect((outcome as KeyBindingFailed).code, BiometricError.userCanceled);
      expect(d.controller.phase, VaultPhase.setup);
      expect(d.controller.existingKeyOnDevice, isTrue);
      expect(await d.services.server.devices(), isEmpty);

      // The key is still there; registering it reads it back and asks again.
      final existing = d.fake.keyFor('vault')!.xWingKey!.spki;
      final again =
          await d.controller.registerExistingKey(useDeviceCredentials: false);
      expect(again, isA<Provisioned>());
      expect(d.controller.record!.choice, VaultKeyChoice.xWing);
      expect(d.fake.keyFor('vault')!.xWingKey!.spki, existing);
      final item = d.services.repository.items.first;
      expect(await d.controller.reveal(item), isA<Revealed>());
    });
  });

  test('a device without X-Wing is told so before anything is created',
      () async {
    final d = TestDevice(DevicePlatform.android);
    d.fake.xWingSupported = false;
    d.use();
    await d.controller.start();
    expect((await d.controller.preflight()).xWingSupported, isFalse);
    final outcome = await d.controller
        .provision(choice: VaultKeyChoice.xWing, useDeviceCredentials: false);
    expect(outcome, isA<KeyCreationFailed>());
    expect((outcome as KeyCreationFailed).code, BiometricError.notSupported);
    expect(d.fake.keyFor('vault'), isNull);
  });

  test(
      'moving a classical vault to X-Wing: the server re-seals, device-only '
      'items are lost', () async {
    final d = await TestDevice.start(DevicePlatform.android);
    await d.provision(VaultKeyChoice.ec);
    expect((await d.controller.preflight()).xWingSupported, isTrue);
    final note =
        await d.controller.addNote(title: 'Diary', body: 'only on this device');
    expect(note.format, SealFormat.direct);

    final outcome =
        await d.controller.reprovision(choice: VaultKeyChoice.xWing);
    expect(outcome, isA<Provisioned>());
    outcome as Provisioned;
    expect(outcome.generation, 2);
    expect(outcome.scheme, isA<HpkeXWingScheme>());
    final record = d.controller.record!;
    expect(record.choice, VaultKeyChoice.xWing);
    expect(d.controller.keyState, VaultKeyState.healthy);

    // The server's secrets arrive again, now as HPKE payloads.
    final wifi = d.services.repository.byId('server-wifi')!;
    expect(wifi.format, SealFormat.hpke);
    expect(wifi.recipientKey, record.encryptionKeyFingerprint);
    expect(((await d.controller.reveal(wifi)) as Revealed).plaintext,
        'violet-harbor-42-lantern');
    // Nothing carries the note over: only the deleted key could open it.
    expect(d.controller.accessFor(note), ItemAccess.lost);
    expect(await d.controller.reveal(note), isNot(isA<Revealed>()));

    // New notes are sealed to the X-Wing key, and re-provisioning keeps it.
    final fresh = await d.controller.addNote(title: 'New', body: 'x' * 500);
    expect(fresh.format, SealFormat.hpke);
    expect(
        ((await d.controller.reveal(fresh)) as Revealed).plaintext, 'x' * 500);
    final again = await d.controller.reprovision();
    expect(again, isA<Provisioned>());
    expect(d.controller.record!.choice, VaultKeyChoice.xWing);
  });

  test('the server never goes back from X-Wing to a classical key', () async {
    final d = await TestDevice.start(DevicePlatform.ios);
    await d.provision(VaultKeyChoice.xWing);
    final registered = (await d.services.server.devices()).single;

    final outcome = await d.controller.reprovision(choice: VaultKeyChoice.ec);
    expect(outcome, isA<RegistrationFailed>());
    outcome as RegistrationFailed;
    expect(outcome.rejected, isTrue);
    expect(outcome.message, contains('post-quantum'));
    // The server still holds the X-Wing registration, and says why.
    final still = (await d.services.server.devices()).single;
    expect(still.keyFingerprint, registered.keyFingerprint);
    expect(still.generation, 1);
    expect(
        d.services.server.audit.entries
            .where((e) => e.event == 'vault.register.rejected')
            .single
            .detail,
        contains('Downgrade'));
    // The device now holds a key the server doesn't know.
    expect(d.controller.keyState, VaultKeyState.replaced);

    // Going back to X-Wing works.
    final back = await d.controller.reprovision(choice: VaultKeyChoice.xWing);
    expect(back, isA<Provisioned>());
    expect((back as Provisioned).generation, 2);
  });

  test('an item sealed for another purpose does not open as a vault item',
      () async {
    final d = await TestDevice.start(DevicePlatform.android);
    await d.provision(VaultKeyChoice.xWing);
    final scheme = d.controller.record!.scheme as HpkeXWingScheme;

    SealedItem sealedWith(Uint8List? info) => SealedItem.seal(
          id: 'x-${info?.length}',
          title: 'x',
          origin: ItemOrigin.shared,
          scheme: HpkeXWingScheme(scheme.publicKeySpki, info: info),
          plaintext: 'secret',
          createdAt: DateTime.utc(2026),
        );

    expect(
        await d.controller.reveal(sealedWith(vaultHpkeInfo)), isA<Revealed>());
    for (final info in [null, Uint8List.fromList(utf8.encode('other/v1'))]) {
      final outcome = await d.controller.reveal(sealedWith(info));
      expect(outcome, isA<RevealFailed>());
      outcome as RevealFailed;
      expect(outcome.code, BiometricError.invalidInput);
      // The key is fine: it is this payload that doesn't belong here.
      expect(outcome.ciphertextRejected, isTrue);
      expect(d.controller.keyState, VaultKeyState.healthy);
    }
  });

  test('the key choice follows what getKeyInfo reports', () {
    VaultKeyChoice choiceFor(KeyType? keyType,
            [DecryptionAlgorithm? decryptionAlgorithm]) =>
        VaultKeyChoice.fromKey(
          keyType: keyType?.name,
          decryptionAlgorithm: decryptionAlgorithm?.name,
        );

    // An X-Wing key decides, whatever signs beside it.
    for (final type in KeyType.values) {
      expect(choiceFor(type, DecryptionAlgorithm.xWing), VaultKeyChoice.xWing);
    }
    expect(choiceFor(KeyType.ecdsaP256, DecryptionAlgorithm.classical),
        VaultKeyChoice.ec);
    expect(choiceFor(KeyType.rsa2048, DecryptionAlgorithm.classical),
        VaultKeyChoice.rsa);
    expect(choiceFor(KeyType.rsa3072), VaultKeyChoice.rsa);
    expect(choiceFor(null), VaultKeyChoice.ec);
  });
}

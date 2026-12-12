import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/testing.dart';
import 'package:examples_shared/ui.dart';
import 'package:flutter/services.dart' show PlatformException;
import 'package:flutter_test/flutter_test.dart';
import 'package:secure_vault_example/client/reveal_service.dart';
import 'package:secure_vault_example/client/sharing.dart';
import 'package:secure_vault_example/client/vault_controller.dart';
import 'package:secure_vault_example/models/sealed_item.dart';
import 'package:secure_vault_example/models/vault_key_record.dart';
import 'package:secure_vault_example/server/provisioning_server.dart';

import 'support/test_device.dart';

void main() {
  restorePluginPlatformAfterEachTest();

  for (final (platform, choice) in [
    (DevicePlatform.android, VaultKeyChoice.ec),
    (DevicePlatform.android, VaultKeyChoice.rsa),
    (DevicePlatform.ios, VaultKeyChoice.ec),
    (DevicePlatform.ios, VaultKeyChoice.rsa),
    (DevicePlatform.android, VaultKeyChoice.xWing),
    (DevicePlatform.ios, VaultKeyChoice.xWing),
  ]) {
    test(
        '${platform.label} ${choice.name}: new biometric enrollment shreds '
        'device notes; re-provisioning restores server secrets', () async {
      final d = await TestDevice.start(platform);
      await d.provision(choice);
      final note = await d.controller
          .addNote(title: 'Diary', body: 'This exists only on this device.');
      final address = await d.controller.myAddress();
      final shared = await d.controller.importShared(sealForRecipient(address,
          title: 'From a friend', secret: 'hello', from: 'friend'));
      final oldFingerprint = d.controller.record!.encryptionKeyFingerprint;

      d.fake.simulateBiometricEnrollmentChange();

      final wifi = d.services.repository.byId('server-wifi')!;
      final failed = await d.controller.reveal(wifi);
      expect(failed, isA<RevealFailed>());
      failed as RevealFailed;
      expect(failed.code, BiometricError.keyInvalidated);
      expect(failed.keyUnusable, isTrue);
      expect(d.controller.keyState, VaultKeyState.invalidated);
      expect(d.controller.accessFor(wifi), ItemAccess.awaitingReseal);
      expect(d.controller.accessFor(note), ItemAccess.lost);
      expect(d.controller.accessFor(shared), ItemAccess.lost);

      // A relaunch reaches the same conclusion via getKeyInfo(checkValidity).
      final health = await d.controller.refreshKeyHealth();
      expect(health.status, KeyHealthStatus.invalidated);
      expect(await d.controller.keys.existsAndValid(), isFalse);

      final outcome = await d.controller.reprovision();
      expect(outcome, isA<Provisioned>());
      expect((outcome as Provisioned).generation, 2);
      expect(d.controller.keyState, VaultKeyState.healthy);
      final record = d.controller.record!;
      expect(record.choice, choice);
      expect(record.encryptionKeyFingerprint, isNot(oldFingerprint));
      expect(d.fake.calls.where((c) => c.method == 'deleteKeys'), isNotEmpty);

      // The server re-sealed its secrets to the new key.
      final fresh = d.services.repository.byId('server-wifi')!;
      expect(fresh.recipientKey, record.encryptionKeyFingerprint);
      final revealed = await d.controller.reveal(fresh);
      expect(revealed, isA<Revealed>());
      expect((revealed as Revealed).plaintext, 'violet-harbor-42-lantern');
      expect(d.services.server.audit.entries.map((e) => e.event),
          contains('vault.reprovisioned'));

      // Device-only items stay sealed to the old key forever.
      expect(d.controller.accessFor(note), ItemAccess.lost);
      expect(d.controller.lostItems.map((i) => i.id),
          unorderedEquals([note.id, shared.id]));
      final attempt = await d.controller.reveal(note);
      expect(attempt, isNot(isA<Revealed>()));
      expect(await d.controller.deleteLostItems(), 2);
      expect(d.services.repository.byId(note.id), isNull);
      expect(d.controller.lostItems, isEmpty);
    });
  }

  for (final platform in [
    DevicePlatform.android,
    DevicePlatform.ios,
    DevicePlatform.macos
  ]) {
    test('${platform.label} a credential-enabled key survives enrollment',
        () async {
      final d = await TestDevice.start(platform);
      await d.provision(VaultKeyChoice.xWing, useDeviceCredentials: true);
      d.fake.simulateBiometricEnrollmentChange();
      final health = await d.controller.refreshKeyHealth();
      expect(health.info.invalidatedByBiometricEnrollment, isFalse);
      expect(health.info.allowsDeviceCredentials, isTrue);
      final item = d.services.repository.items.first;
      expect(await d.controller.reveal(item), isA<Revealed>());
      expect(d.controller.keyState, VaultKeyState.healthy);
    });
  }

  test(
      'losing the X-Wing public key blocks new notes and preserves existing data',
      () async {
    final d = await TestDevice.start(DevicePlatform.android);
    final fake = d.fake;
    await d.provision(VaultKeyChoice.xWing);
    final note = await d.controller.addNote(title: 'Keep', body: 'secret');
    final count = d.services.repository.items.length;
    fake.alter = (info) => info.decryptingPublicKey = null;
    await expectLater(
        d.controller.addNote(title: 'Reject', body: 'new'), throwsStateError);
    expect(d.services.repository.items, hasLength(count));
    expect(d.controller.keyState, VaultKeyState.unavailable);
    expect(d.controller.accessFor(note), ItemAccess.unavailable);
    await expectLater(
        d.controller.myAddress(), throwsA(isA<SharingException>()));
    expect(await d.controller.deleteLostItems(), 0);
    expect(await d.controller.registerExistingKey(useDeviceCredentials: false),
        isA<KeyCreationFailed>());
    fake.alter = (_) => throw PlatformException(code: 'notAvailable');
    await d.controller.reconcile();
    expect(d.controller.keyState, VaultKeyState.unavailable);
    expect((await d.controller.syncServerItems()).ok, isFalse);
    expect(d.services.repository.items, hasLength(count));
    await expectLater(
        d.controller.addNote(title: 'Reject', body: 'new'), throwsStateError);
    fake.alter = null;
    await d.controller.reconcile();
    expect(d.controller.keyState, VaultKeyState.healthy);
    expect(await d.controller.reveal(note), isA<Revealed>());
  });

  test('an unavailable post-decryption probe preserves the registered key',
      () async {
    final d = await TestDevice.start(DevicePlatform.ios);
    await d.provision(VaultKeyChoice.xWing);
    final note = await d.controller.addNote(title: 'Keep', body: 'secret');
    final record = d.controller.record;
    d.fake.enqueueResult(FakeOperation.decrypt, BiometricError.invalidInput);
    d.fake.alter = (_) => throw PlatformException(code: 'notAvailable');
    final failure = await d.controller.reveal(note) as RevealFailed;
    expect(failure.health!.status, KeyHealthStatus.unavailable);
    expect(failure.keyUnusable, isFalse);
    expect(failure.ciphertextRejected, isFalse);
    expect(d.controller.keyState, VaultKeyState.unavailable);
    expect(d.controller.accessFor(note), ItemAccess.unavailable);
    expect(await d.controller.deleteLostItems(), 0);
    final retry =
        await d.controller.registerExistingKey(useDeviceCredentials: false);
    expect((retry as KeyCreationFailed).code, BiometricError.notAvailable);
    expect(d.controller.busy, isNull);
    expect(d.controller.record, same(record));
    d.fake.alter = null;
    await d.controller.retryKeyCheck();
    expect(d.controller.keyState, VaultKeyState.healthy);
    expect(await d.controller.reveal(note), isA<Revealed>());
  });

  test('an old Apple RSA key allows a reveal before its SPKI is cached',
      () async {
    final d = await TestDevice.start(DevicePlatform.ios);
    final fake = d.fake;
    await d.provision(VaultKeyChoice.rsa);
    final note = await d.controller.addNote(title: 'Keep', body: 'secret');
    fake.alter = (info) => info.publicKey = null;
    await d.controller.reconcile();
    expect(d.controller.keyState, VaultKeyState.legacyRsa);
    expect(d.controller.accessFor(note), ItemAccess.readable);
    await expectLater(
        d.controller.addNote(title: 'Reject', body: 'new'), throwsStateError);
    fake.alter = null;
    expect(await d.controller.reveal(note), isA<Revealed>());
    expect(d.controller.keyState, VaultKeyState.healthy);
  });

  test('a build without X-Wing keeps keys and data until support returns',
      () async {
    final d = await TestDevice.start(DevicePlatform.android);
    await d.provision(VaultKeyChoice.xWing);
    final note = await d.controller.addNote(title: 'Keep', body: 'secret');
    d.fake.xWingSupported = false;
    await d.controller.reconcile();
    expect(d.controller.keyState, VaultKeyState.unavailable);
    await expectLater(
        d.controller.addNote(title: 'Reject', body: 'new'), throwsStateError);
    expect(await d.controller.reprovision(), isA<KeyCreationFailed>());
    expect(d.callCount('deleteKeys'), 0);
    expect(await d.controller.deleteLostItems(), 0);
    d.fake.xWingSupported = true;
    await d.controller.reconcile();
    expect(await d.controller.reveal(note), isA<Revealed>());
  });

  test('a silent alias cannot be registered as a vault key', () async {
    final d = await TestDevice.start(DevicePlatform.ios);
    await d.services.api.createKeys(
      keyAlias: 'vault',
      config: CreateKeysConfig(
          keyTypes: [KeyType.ecdsaP256], requireAuthentication: false),
    );
    expect(await d.controller.registerExistingKey(useDeviceCredentials: true),
        isA<KeyCreationFailed>());
    expect(await d.services.server.devices(), isEmpty);
  });

  test('a key deleted behind the app’s back: keyNotFound → missing', () async {
    final d = await TestDevice.start(DevicePlatform.android);
    await d.provision(VaultKeyChoice.ec);
    await d.fake.deleteKeys('vault');

    final outcome =
        await d.controller.reveal(d.services.repository.items.first);
    expect(outcome, isA<RevealFailed>());
    expect((outcome as RevealFailed).code, BiometricError.keyNotFound);
    expect(d.controller.keyState, VaultKeyState.missing);

    // On the next launch the reconciliation finds the same.
    final relaunched = VaultController(d.services);
    await relaunched.start();
    expect(relaunched.phase, VaultPhase.ready);
    expect(relaunched.keyState, VaultKeyState.missing);
    relaunched.dispose();
  });

  test('reconcile on launch detects an invalidated key before any reveal',
      () async {
    final d = await TestDevice.start(DevicePlatform.macos);
    await d.provision(VaultKeyChoice.ec);
    d.fake.simulateBiometricEnrollmentChange();
    final relaunched = VaultController(d.services);
    await relaunched.start();
    expect(relaunched.keyState, VaultKeyState.invalidated);
    expect(relaunched.accessFor(d.services.repository.byId('server-wifi')!),
        ItemAccess.awaitingReseal);
    relaunched.dispose();
  });

  test('a re-provisioning whose registration fails leaves a clear state',
      () async {
    final d = await TestDevice.start(DevicePlatform.android);
    await d.provision(VaultKeyChoice.ec);
    d.fake.simulateBiometricEnrollmentChange();
    await d.controller.refreshKeyHealth();
    d.services.transport.failNext(ProvisioningServer.registerRoute);

    final failed = await d.controller.reprovision();
    expect(failed, isA<RegistrationFailed>());
    // A new key exists, but the server still has the old one.
    expect(d.controller.keyState, VaultKeyState.replaced);
    expect(d.controller.record!.generation, 1);

    final retry = await d.controller.reprovision();
    expect(retry, isA<Provisioned>());
    expect(d.controller.keyState, VaultKeyState.healthy);
    expect(d.controller.record!.generation, 2);
  });

  test('notes cannot be added while the key is unusable', () async {
    final d = await TestDevice.start(DevicePlatform.android);
    await d.provision(VaultKeyChoice.rsa);
    d.fake.invalidate(alias: 'vault');
    await expectLater(
        d.controller.addNote(title: 't', body: 'b'), throwsStateError);
    expect(d.controller.keyState, VaultKeyState.invalidated);
    expect(
        d.controller.accessFor(SealedItem.seal(
          id: 'n',
          title: 'n',
          origin: ItemOrigin.device,
          scheme: d.controller.record!.scheme,
          plaintext: 'x',
          createdAt: DateTime.utc(2026),
        )),
        ItemAccess.lost);
  });
}

import 'package:biometric_signature/biometric_signature.dart';
import 'package:biometric_signature/biometric_signature_platform_interface.dart'
    show BiometricSignaturePlatform;
import 'package:examples_shared/crypto.dart';
import 'package:examples_shared/testing.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart' show PlatformException;
import 'package:flutter_test/flutter_test.dart';
import 'package:secure_vault_example/app.dart';
import 'package:secure_vault_example/client/vault_controller.dart';
import 'package:secure_vault_example/models/vault_key_record.dart';

import 'support/test_device.dart';

class _FailingResetPlatform extends SoftwareBiometricPlatform {
  _FailingResetPlatform() : super(simulatedPlatform: DevicePlatform.android);

  int attempts = 0;

  @override
  Future<bool> deleteAllKeys() async {
    attempts++;
    if (attempts == 1) return false;
    if (attempts == 2) throw PlatformException(code: 'notAvailable');
    return super.deleteAllKeys();
  }
}

void main() {
  restorePluginPlatformAfterEachTest();

  void tallView(WidgetTester tester) {
    tester.view.physicalSize = const Size(1000, 2600);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
  }

  testWidgets('a first-launch key error can be retried from setup',
      (tester) async {
    tallView(tester);
    final d = TestDevice(DevicePlatform.android)..use();
    d.fake.alter = (_) => throw PlatformException(code: 'notAvailable');
    await tester.pumpWidget(SecureVaultApp(services: d.services));
    await tester.pumpAndSettle();
    final controller = AppScope.read(tester.element(find.byType(MaterialApp)));
    expect(controller.phase, VaultPhase.setup);
    expect(controller.existingKeyOnDevice, isFalse);
    expect(controller.keyState, VaultKeyState.unavailable);
    expect(find.text('Key information unavailable'), findsOneWidget);
    expect(find.text('Replace it'), findsNothing);
    final deviceId = controller.repo.deviceId;
    await tester.tap(find.text('Retry key check'));
    await tester.pumpAndSettle();
    expect(controller.busy, isNull);
    expect(controller.existingKeyOnDevice, isFalse);
    expect(find.text('Retry key check'), findsOneWidget);

    d.fake.alter = null;
    await tester.tap(find.text('Retry key check'));
    await tester.pumpAndSettle();
    expect(controller.repo.deviceId, deviceId);
    expect(controller.keyState, VaultKeyState.missing);
    expect(d.callCount('createKeys'), 0);
    expect(d.callCount('deleteKeys'), 0);
    expect(find.text('Retry key check'), findsNothing);
    await tester.tap(find.text('Create vault key'));
    await tester.pumpAndSettle();
    expect(controller.phase, VaultPhase.ready);
  });

  testWidgets('a failed reveal probe clears the spinner and allows a retry',
      (tester) async {
    tallView(tester);
    final d = await TestDevice.start(DevicePlatform.android);
    await d.provision(VaultKeyChoice.xWing);
    await tester.pumpWidget(SecureVaultApp(services: d.services));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Office Wi-Fi password'));
    await tester.pumpAndSettle();

    d.fake.enqueueResult(FakeOperation.decrypt, BiometricError.unknown);
    d.fake.alter = (_) => throw PlatformException(code: 'notAvailable');
    final reveal = find.byKey(const ValueKey('reveal-button'));
    await tester.tap(reveal);
    await tester.pumpAndSettle();
    expect(find.text('Waiting for authentication…'), findsNothing);
    expect(find.text('Key information unavailable'), findsOneWidget);
    expect(find.text('Sync a fresh copy'), findsNothing);
    expect(find.text('Unrecoverable'), findsNothing);
    expect(d.callCount('decryptBytes'), 1);
    d.fake.alter = null;
    await tester.tap(find.text('Retry key check'));
    await tester.pumpAndSettle();
    expect(find.text('Key information unavailable'), findsNothing);
    expect(d.callCount('decryptBytes'), 1);
    await tester.tap(reveal);
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('plaintext')), findsOneWidget);
    await tester.pump(const Duration(seconds: 31));
  });

  testWidgets('key status offers retry for an outage and recovery for damage',
      (tester) async {
    tallView(tester);
    final d = await TestDevice.start(DevicePlatform.ios);
    await d.provision(VaultKeyChoice.xWing);
    await tester.pumpWidget(SecureVaultApp(services: d.services));
    await tester.pumpAndSettle();
    d.fake.alter = (_) => throw PlatformException(code: 'notAvailable');
    await tester.tap(find.byTooltip('Key status'));
    await tester.pumpAndSettle();
    expect(find.text('Retry key check'), findsOneWidget);
    expect(find.text('Re-provision vault key'), findsNothing);
    d.fake.alter = (info) {
      info.isValid = false;
      info.publicKey = null;
      info.decryptingPublicKey = null;
    };
    await tester.tap(find.text('Retry key check'));
    await tester.pumpAndSettle();
    expect(find.text('Re-provision vault key'), findsOneWidget);
    await tester.pageBack();
    await tester.pumpAndSettle();
    expect(find.text('Vault key invalidated'), findsOneWidget);
    expect(find.text('Re-provision'), findsOneWidget);
    expect(d.callCount('deleteKeys'), 0);
  });

  testWidgets('setup → vault → reveal → auto-hide', (tester) async {
    tallView(tester);
    final device = TestDevice(DevicePlatform.android)..use();
    await tester.pumpWidget(SecureVaultApp(services: device.services));
    await tester.pumpAndSettle();

    expect(find.text('Authenticate to reveal a secret'), findsOneWidget);
    expect(find.text('Screen lock is set'), findsOneWidget);
    expect(find.textContaining('Hybrid mode'), findsOneWidget);

    await tester.tap(find.text('Create vault key'));
    await tester.pumpAndSettle();

    // The vault shows the server's sealed secrets.
    expect(find.text('ECIES (Android hybrid)'), findsOneWidget);
    expect(find.text('Office Wi-Fi password'), findsOneWidget);
    expect(find.text('Account recovery codes'), findsOneWidget);
    expect(find.text('Add note'), findsOneWidget);

    await tester.tap(find.text('Office Wi-Fi password'));
    await tester.pumpAndSettle();
    expect(find.text('Cryptographic gate'), findsOneWidget);
    expect(find.byKey(const ValueKey('plaintext')), findsNothing);

    await tester.tap(find.byKey(const ValueKey('reveal-button')));
    await tester.pump();
    await tester.pump();
    final plaintext = find.byKey(const ValueKey('plaintext'));
    expect(plaintext, findsOneWidget);
    expect(tester.widget<Text>(plaintext).data, 'violet-harbor-42-lantern');
    expect(find.text('Biometric'), findsOneWidget);
    expect(find.text('Hides in 30 s'), findsOneWidget);
    expect(device.callCount('decrypt'), 1);

    await tester.pump(const Duration(seconds: 10));
    expect(find.text('Hides in 20 s'), findsOneWidget);
    await tester.pump(const Duration(seconds: 21));
    expect(plaintext, findsNothing);
    expect(find.byKey(const ValueKey('reveal-button')), findsOneWidget);
  });

  testWidgets('the plaintext hides when the app goes to the background',
      (tester) async {
    tallView(tester);
    final device = TestDevice(DevicePlatform.ios)..use();
    await tester.pumpWidget(SecureVaultApp(services: device.services));
    await tester.pumpAndSettle();
    await tester.tap(find.text('RSA-OAEP'));
    await tester.pumpAndSettle();
    expect(find.textContaining('MGF1-SHA-256'), findsOneWidget);
    await tester.tap(find.text('Create vault key'));
    await tester.pumpAndSettle();
    expect(find.text('RSA-OAEP (Apple)'), findsOneWidget);

    await tester.tap(find.text('Account recovery codes'));
    await tester.pumpAndSettle();
    expect(find.textContaining('wrapped data key'), findsOneWidget);
    await tester.tap(find.byKey(const ValueKey('reveal-button')));
    await tester.pump();
    await tester.pump();
    expect(find.byKey(const ValueKey('plaintext')), findsOneWidget);

    // resumed → inactive → hidden (backgrounded) → inactive → resumed.
    for (final state in [
      AppLifecycleState.inactive,
      AppLifecycleState.hidden,
      AppLifecycleState.inactive,
      AppLifecycleState.resumed,
    ]) {
      tester.binding.handleAppLifecycleStateChanged(state);
      await tester.pump();
    }
    expect(find.byKey(const ValueKey('plaintext')), findsNothing);
  });

  testWidgets('an X-Wing vault: HPKE items, revealed with decryptBytes',
      (tester) async {
    tallView(tester);
    final device = TestDevice(DevicePlatform.ios)..use();
    await tester.pumpWidget(SecureVaultApp(services: device.services));
    await tester.pumpAndSettle();
    // The choices scroll sideways where three don't fit.
    await tester.ensureVisible(find.text('X-Wing (post-quantum)'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('X-Wing (post-quantum)'));
    await tester.pumpAndSettle();
    expect(find.textContaining('ML-KEM-768 + X25519'), findsOneWidget);
    await tester.tap(find.text('Create vault key'));
    await tester.pumpAndSettle();
    expect(find.text('HPKE (X-Wing)'), findsOneWidget);
    // The signing key confirmed the X-Wing key for the server.
    expect(device.callCount('createSignature'), 1);

    // The long item needs no envelope.
    await tester.tap(find.text('Account recovery codes'));
    await tester.pumpAndSettle();
    expect(find.textContaining('wrapped data key'), findsNothing);
    expect(find.textContaining('1120-byte X-Wing encapsulated key'),
        findsOneWidget);
    await tester.tap(find.byKey(const ValueKey('reveal-button')));
    await tester.pump();
    await tester.pump();
    expect(find.byKey(const ValueKey('plaintext')), findsOneWidget);
    expect(device.callCount('decryptBytes'), 1);
    expect(device.callCount('decrypt'), 0);
    // Let the auto-hide timer run out.
    await tester.pump(const Duration(seconds: 31));
  });

  testWidgets('a classical vault can move to X-Wing from the key status',
      (tester) async {
    tallView(tester);
    final device = TestDevice(DevicePlatform.android)..use();
    await tester.pumpWidget(SecureVaultApp(services: device.services));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Create vault key'));
    await tester.pumpAndSettle();
    expect(find.text('ECIES (Android hybrid)'), findsOneWidget);

    await tester.tap(find.byTooltip('Key status'));
    await tester.pumpAndSettle();
    final move = find.byKey(const ValueKey('keyStatus.moveToXWing'));
    await tester.ensureVisible(move);
    await tester.pumpAndSettle();
    await tester.tap(move);
    await tester.pumpAndSettle();
    // The dialog says what is lost before anything is deleted.
    expect(find.textContaining('become unreadable forever'), findsOneWidget);
    expect(device.callCount('deleteKeys'), 0);
    await tester.tap(find.text('Move to X-Wing'));
    await tester.pumpAndSettle();

    expect(device.fake.keyFor('vault')!.xWingKey, isNotNull);
    expect(find.text('HPKE (X-Wing)'), findsWidgets);
    // Already post-quantum: nothing left to move to.
    expect(move, findsNothing);
  });

  testWidgets('X-Wing is not offered where the device cannot create it',
      (tester) async {
    tallView(tester);
    final device = TestDevice(DevicePlatform.android)..use();
    device.fake.xWingSupported = false;
    await tester.pumpWidget(SecureVaultApp(services: device.services));
    await tester.pumpAndSettle();
    expect(find.textContaining('X-Wing is not offered'), findsOneWidget);
    await tester.ensureVisible(find.text('X-Wing (post-quantum)'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('X-Wing (post-quantum)'), warnIfMissed: false);
    await tester.pumpAndSettle();
    // The disabled segment didn't take the tap.
    expect(find.textContaining('Hybrid mode'), findsOneWidget);
  });

  testWidgets('setup tells an unavailable sensor from no enrollment',
      (tester) async {
    tallView(tester);
    final device = TestDevice(DevicePlatform.android)..use();
    // Android also says that nothing is enrolled.
    device.fake.availability = BiometricAvailability(
        canAuthenticate: false,
        hasEnrolledBiometrics: false,
        availableBiometrics: [],
        reason: 'BIOMETRIC_ERROR_HW_UNAVAILABLE');
    await tester.pumpWidget(SecureVaultApp(services: device.services));
    await tester.pumpAndSettle();
    expect(find.text('Biometrics unavailable (notAvailable)'), findsOneWidget);
    expect(find.text('BIOMETRIC_ERROR_HW_UNAVAILABLE'), findsOneWidget);
  });

  testWidgets('Android credential switch and live policy agree',
      (tester) async {
    tallView(tester);
    final device = TestDevice(DevicePlatform.android)..use();
    await tester.pumpWidget(SecureVaultApp(services: device.services));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Accept the device PIN / passcode too'));
    await tester.pumpAndSettle();
    expect(find.textContaining('survive biometric enrollment changes'),
        findsOneWidget);
    await tester.tap(find.text('Create vault key'));
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Key status'));
    await tester.pumpAndSettle();
    expect(find.text('Accepted'), findsOneWidget);
    expect(find.text('Enrollment change invalidates key'), findsOneWidget);
    expect(find.text('No'), findsOneWidget);
  });

  testWidgets('failed deletion keeps demo records and offers a reset retry',
      (tester) async {
    tallView(tester);
    final device = TestDevice(DevicePlatform.android);
    BiometricSignaturePlatform.instance = _FailingResetPlatform();
    await tester.pumpWidget(SecureVaultApp(services: device.services));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Create vault key'));
    await tester.pumpAndSettle();
    final controller = AppScope.read(tester.element(find.byType(MaterialApp)));
    final note = await controller.addNote(title: 'Keep', body: 'secret');
    final record = controller.record!;
    final saved = controller.repo.items;
    await tester.tap(find.byTooltip('Server console'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Faults'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Reset demo'));
    await tester.pumpAndSettle();
    for (final label in ['Reset', 'Retry reset']) {
      await tester.tap(find.widgetWithText(FilledButton, label));
      await tester.pumpAndSettle();
      expect(find.text('Reset incomplete'), findsOneWidget);
      expect(controller.busy, isNull);
      expect(controller.phase, VaultPhase.ready);
      expect(controller.keyState, VaultKeyState.unavailable);
      expect(controller.repo.items, saved);
      expect(controller.record, same(record));
      expect(controller.lostItems, isEmpty);
      expect((await device.services.server.devices()).single.deviceId,
          record.deviceId);
    }
    await controller.repo.load();
    expect(controller.repo.byId(note.id)!.ciphertext, note.ciphertext);
    expect(controller.record!.toJson(), record.toJson());
    await tester.tap(find.widgetWithText(FilledButton, 'Retry reset'));
    await tester.pumpAndSettle();
    expect(controller.phase, VaultPhase.setup);
    expect(controller.repo.items, isEmpty);
    expect(await device.services.server.devices(), isEmpty);
  });

  testWidgets('Windows explains why there is no vault', (tester) async {
    tallView(tester);
    final device = TestDevice(DevicePlatform.windows)..use();
    await tester.pumpWidget(SecureVaultApp(services: device.services));
    await tester.pumpAndSettle();
    expect(find.text('Windows Hello cannot decrypt'), findsOneWidget);
    expect(find.text('Create vault key'), findsNothing);
    expect(find.text('Seal a secret for another vault'), findsOneWidget);
    expect(find.text('Windows Hello is set up'), findsOneWidget);
  });
}

import 'package:examples_shared/crypto.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:secure_vault_example/app.dart';

import 'support/test_device.dart';

void main() {
  restorePluginPlatformAfterEachTest();

  void tallView(WidgetTester tester) {
    tester.view.physicalSize = const Size(1000, 2600);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
  }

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

import 'package:biometric_signature/biometric_signature_platform_interface.dart';
import 'package:biometric_signature_example/app.dart';
import 'package:biometric_signature_example/state/explorer_state.dart';
import 'package:examples_shared/attestation.dart';
import 'package:examples_shared/testing.dart';
import 'package:examples_shared/ui.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

/// Verifies synchronously (no isolate, which widget tests cannot await)
/// and trusts the fake platform's synthetic attestation root.
AttestationInspector _trustingSynthetic(String rootSpkiSha256) => ({
      required chain,
      required expectedChallenge,
      required expectedPublicKey,
    }) async =>
        AttestationVerifier(trustedRootSpkiSha256: {rootSpkiSha256}).verify(
          chain: chain,
          expectedChallenge: expectedChallenge,
          expectedPublicKey: expectedPublicKey,
        );

Future<SoftwareBiometricPlatform> _pumpExplorer(
  WidgetTester tester,
  DevicePlatform platform, {
  Size size = const Size(480, 1000),
}) async {
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
  debugDevicePlatformOverride = platform;
  final fake = SoftwareBiometricPlatform(simulatedPlatform: platform);
  BiometricSignaturePlatform.instance = fake;
  await tester.pumpWidget(ExplorerApp(
    attestationInspector: _trustingSynthetic(fake.syntheticRootSpkiSha256),
  ));
  await tester.pumpAndSettle();
  return fake;
}

Future<void> _go(WidgetTester tester, ExplorerDestination d) async {
  final bar = find.byType(NavigationBar).evaluate().isNotEmpty
      ? find.byType(NavigationBar)
      : find.byType(NavigationRail);
  final icon = find.descendant(of: bar, matching: find.byIcon(d.icon));
  final target = icon.evaluate().isNotEmpty
      ? icon.first
      : find.descendant(of: bar, matching: find.byIcon(d.selectedIcon)).first;
  // The rail scrolls on short, wide screens.
  await tester.ensureVisible(target);
  await tester.pumpAndSettle();
  await tester.tap(target);
  await tester.pumpAndSettle();
  expect(find.byKey(ValueKey('screen.${d.name}')), findsOneWidget);
}

Future<void> _tap(WidgetTester tester, Finder finder) async {
  await tester.ensureVisible(finder);
  await tester.pumpAndSettle();
  await tester.tap(finder);
  await tester.pumpAndSettle();
}

Future<void> _tapKey(WidgetTester tester, String key) =>
    _tap(tester, find.byKey(ValueKey(key)));

Future<void> _choose(WidgetTester tester, String controlKey, String label) =>
    _tap(
      tester,
      find.descendant(
        of: find.byKey(ValueKey(controlKey)),
        matching: find.text(label),
      ),
    );

void main() {
  late BiometricSignaturePlatform original;

  setUpAll(() => original = BiometricSignaturePlatform.instance);
  tearDownAll(() => BiometricSignaturePlatform.instance = original);
  tearDown(() => debugDevicePlatformOverride = null);

  testWidgets('narrow Android layout: every destination renders',
      (tester) async {
    final fake = await _pumpExplorer(tester, DevicePlatform.android,
        size: const Size(360, 740));
    expect(find.byType(NavigationBar), findsOneWidget);
    // Availability and device lock are read on launch.
    expect(fake.calls.map((c) => c.method),
        containsAll(['biometricAuthAvailable', 'isDeviceLockSet']));
    expect(find.text('canAuthenticate'), findsOneWidget);
    for (final d in ExplorerDestination.values.reversed) {
      await _go(tester, d);
      expect(tester.takeException(), isNull);
    }
  });

  testWidgets('wide iOS layout uses a navigation rail', (tester) async {
    await _pumpExplorer(tester, DevicePlatform.ios,
        size: const Size(1200, 900));
    expect(find.byType(NavigationRail), findsOneWidget);
    expect(find.byType(NavigationBar), findsNothing);
    for (final d in ExplorerDestination.values) {
      await _go(tester, d);
      expect(tester.takeException(), isNull);
    }
  });

  testWidgets('landscape phone: the rail scrolls instead of overflowing',
      (tester) async {
    await _pumpExplorer(tester, DevicePlatform.android,
        size: const Size(900, 400));
    expect(find.byType(NavigationRail), findsOneWidget);
    await _go(tester, ExplorerDestination.errors);
    expect(tester.takeException(), isNull);
  });

  testWidgets('changing strength immediately refreshes the Device result',
      (tester) async {
    final fake = await _pumpExplorer(tester, DevicePlatform.android);
    expect(fake.lastBiometricStrength, BiometricStrength.strong);
    expect(find.text('[fingerprint]'), findsOneWidget);

    final strong = fake.availability;
    fake.availability = BiometricAvailability(
      canAuthenticate: true,
      hasEnrolledBiometrics: true,
      availableBiometrics: [BiometricType.face, BiometricType.fingerprint],
    );
    await _choose(tester, 'device.biometricStrength', 'weak');
    expect(fake.lastBiometricStrength, BiometricStrength.weak);
    expect(find.text('[face, fingerprint]'), findsOneWidget);
    expect(find.text('[fingerprint]'), findsNothing);

    fake.availability = strong;
    await _choose(tester, 'device.biometricStrength', 'strong');
    expect(fake.lastBiometricStrength, BiometricStrength.strong);
    expect(find.text('[fingerprint]'), findsOneWidget);
    expect(find.text('[face, fingerprint]'), findsNothing);
  });

  testWidgets('Android hardware stays separate from prompt availability',
      (tester) async {
    final fake = await _pumpExplorer(tester, DevicePlatform.android);
    expect(find.text('biometricHardware'), findsNothing);
    fake.availability.biometricHardware = [
      BiometricType.face,
      BiometricType.fingerprint,
    ];
    await _choose(tester, 'device.biometricStrength', 'weak');
    expect(fake.lastBiometricStrength, BiometricStrength.weak);
    expect(find.text('availableBiometrics'), findsOneWidget);
    expect(find.text('[fingerprint]'), findsOneWidget);
    expect(find.text('biometricHardware'), findsOneWidget);
    expect(find.text('[face, fingerprint]'), findsOneWidget);
    expect(find.textContaining('Class 1'), findsOneWidget);
  });

  testWidgets('the Device screen asks for the supported key types on launch',
      (tester) async {
    final fake = await _pumpExplorer(tester, DevicePlatform.ios);
    // One call for the whole set, not one per type.
    expect(
      [
        for (final call in fake.calls)
          if (call.method == 'supportedKeyTypes')
            call.arguments['typesToCheck'],
      ],
      [null],
    );
    // P-384 is the one type the Secure Enclave can't hold.
    for (final (label, supported) in [
      ('ECDSA P-256', 'true'),
      ('ECDSA P-384', 'false'),
      ('ML-DSA-87', 'true'),
    ]) {
      expect(
        find.descendant(
          of: find.ancestor(
            of: find.text(label),
            matching: find.byType(KeyValueRow),
          ),
          matching: find.text(supported),
        ),
        findsOneWidget,
        reason: label,
      );
    }
  });

  testWidgets('the Device screen asks about every decryption algorithm',
      (tester) async {
    final fake = await _pumpExplorer(tester, DevicePlatform.android);
    expect(
      [
        for (final call in fake.calls)
          if (call.method == 'supportedDecryptionAlgorithms')
            call.arguments['algorithmsToCheck'],
      ],
      [null],
    );
    for (final label in ['Classical', 'X-Wing']) {
      expect(
        find.descendant(
          of: find.ancestor(
            of: find.text(label),
            matching: find.byType(KeyValueRow),
          ),
          matching: find.text('true'),
        ),
        findsOneWidget,
        reason: label,
      );
    }
  });

  testWidgets(
      'X-Wing: the preset creates a second key that opens HPKE payloads',
      (tester) async {
    final fake = await _pumpExplorer(tester, DevicePlatform.ios);

    await _go(tester, ExplorerDestination.keys);
    await _tapKey(tester, 'keys.preset.postQuantumDecryption');
    expect(
        find.byKey(const ValueKey('keys.unsupportedSelection')), findsNothing);
    expect(
        find.text('createKeys will create: ECDSA P-256 with X-Wing decryption'),
        findsOneWidget);
    await _tapKey(tester, 'keys.create');
    expect(find.byKey(const ValueKey('keys.result')), findsOneWidget);
    final key = fake.keyFor('explorer_a')!;
    expect(key.algorithm, 'EC');
    expect(key.xWingKey, isNotNull);
    expect(find.text('isHybridMode: true'), findsOneWidget);

    // The signing key beside it signs as usual.
    await _go(tester, ExplorerDestination.sign);
    await _tapKey(tester, 'sign.run');
    await _tapKey(tester, 'sign.verify');
    expect(find.text('Signature is valid'), findsNWidgets(2));

    // Sealed with HPKE and an info, opened as text and as bytes.
    await _go(tester, ExplorerDestination.decrypt);
    await tester.enterText(
        find.descendant(
            of: find.byKey(const ValueKey('decrypt.info')),
            matching: find.byType(TextField)),
        'explorer/test');
    await tester.pumpAndSettle();
    await _tapKey(tester, 'decrypt.encrypt');
    expect(find.text('HPKE (X-Wing)'), findsOneWidget);
    await _tapKey(tester, 'decrypt.run');
    expect(find.text('Round trip OK: decryptedData equals the plaintext'),
        findsOneWidget);
    await _choose(tester, 'decrypt.method', 'decryptBytes');
    await _tapKey(tester, 'decrypt.run');
    expect(find.text('Round trip OK: decryptedBytes equals the plaintext'),
        findsOneWidget);
    expect(fake.calls.map((c) => c.method),
        containsAll(['decrypt', 'decryptBytes']));

    // Another info than the payload was sealed with doesn't open it.
    await tester.enterText(
        find.descendant(
            of: find.byKey(const ValueKey('decrypt.info')),
            matching: find.byType(TextField)),
        'explorer/other');
    await tester.pumpAndSettle();
    await _tapKey(tester, 'decrypt.run');
    expect(find.textContaining('invalidInput'), findsWidgets);
    expect(find.byKey(const ValueKey('decrypt.roundtrip')), findsNothing);
  });

  testWidgets('a replaced X-Wing key is resealed to, not sent old payloads',
      (tester) async {
    final fake = await _pumpExplorer(tester, DevicePlatform.android);

    await _go(tester, ExplorerDestination.keys);
    await _tapKey(tester, 'keys.preset.postQuantumDecryption');
    await _tapKey(tester, 'keys.create');
    final first = fake.keyFor('explorer_a')!.xWingKey;
    expect(first, isNotNull);

    await _go(tester, ExplorerDestination.decrypt);
    await _tapKey(tester, 'decrypt.encrypt');
    await _tapKey(tester, 'decrypt.run');
    expect(find.text('Round trip OK: decryptedData equals the plaintext'),
        findsOneWidget);

    // Another preset replaces the key under the same alias.
    await _go(tester, ExplorerDestination.keys);
    await _tapKey(tester, 'keys.preset.bestAvailable');
    await _tapKey(tester, 'keys.create');
    final second = fake.keyFor('explorer_a')!.xWingKey;
    expect(second, isNotNull);
    expect(second, isNot(same(first)));

    // The payload sealed to the old key is no longer offered.
    await _go(tester, ExplorerDestination.decrypt);
    final calls = fake.calls.length;
    await _tapKey(tester, 'decrypt.run');
    expect(fake.calls.length, calls);
    expect(find.byType(ErrorBanner), findsNothing);

    // Encrypting again seals to the new key, which opens it.
    await _tapKey(tester, 'decrypt.encrypt');
    await _tapKey(tester, 'decrypt.run');
    expect(find.text('Round trip OK: decryptedData equals the plaintext'),
        findsOneWidget);
    expect(find.byType(ErrorBanner), findsNothing);
  });

  testWidgets('X-Wing on a device without it is flagged and rejected',
      (tester) async {
    final fake = await _pumpExplorer(tester, DevicePlatform.android);
    fake.xWingSupported = false;
    await _tapKey(tester, 'device.decryptionAlgorithms');

    await _go(tester, ExplorerDestination.keys);
    await _tapKey(tester, 'keys.preset.postQuantumDecryption');
    expect(find.byKey(const ValueKey('keys.unsupportedSelection')),
        findsOneWidget);
    await _tapKey(tester, 'keys.create');
    expect(fake.keyFor('explorer_a'), isNull);
    expect(find.textContaining('notSupported'), findsWidgets);

    // With classical decryption as a second choice, the same request works.
    await _choose(tester, 'keys.decryptionAlgorithms', 'Classical');
    expect(
        find.byKey(const ValueKey('keys.unsupportedSelection')), findsNothing);
    expect(
        find.text('createKeys will create: ECDSA P-256 with Classical '
            'decryption'),
        findsOneWidget);
    await _tapKey(tester, 'keys.create');
    final key = fake.keyFor('explorer_a')!;
    expect(key.xWingKey, isNull);
    expect(key.decryptionAlgorithm, DecryptionAlgorithm.classical);
    final config = fake.calls
        .lastWhere((c) => c.method == 'createKeys')
        .arguments['config']! as CreateKeysConfig;
    expect(config.decryptionAlgorithms,
        [DecryptionAlgorithm.xWing, DecryptionAlgorithm.classical]);
  });

  testWidgets('Best available: preference lists pick what each device has',
      (tester) async {
    final fake = await _pumpExplorer(tester, DevicePlatform.ios);
    fake.mlDsaSupported = false;
    await _tapKey(tester, 'device.keyTypes');

    await _go(tester, ExplorerDestination.keys);
    await _tapKey(tester, 'keys.preset.bestAvailable');
    // ML-DSA-87 and ML-DSA-65 are skipped on this device.
    expect(
        find.text('createKeys will create: ECDSA P-256 with X-Wing decryption'),
        findsOneWidget);
    expect(find.textContaining('It skips 2 earlier choices'), findsOneWidget);
    await _tapKey(tester, 'keys.create');
    expect(find.byKey(const ValueKey('keys.result')), findsOneWidget);
    final key = fake.keyFor('explorer_a')!;
    expect(key.keyType, KeyType.ecdsaP256);
    expect(key.xWingKey, isNotNull);
    final config = fake.calls
        .lastWhere((c) => c.method == 'createKeys')
        .arguments['config']! as CreateKeysConfig;
    expect(config.keyTypes, [
      KeyType.mlDsa87,
      KeyType.mlDsa65,
      KeyType.ecdsaP256,
      KeyType.rsa2048,
    ]);

    // With ML-DSA the first choice is taken.
    fake.mlDsaSupported = true;
    await _tapKey(tester, 'keys.create');
    expect(fake.keyFor('explorer_a')!.keyType, KeyType.mlDsa87);
  });

  testWidgets('ML-DSA: the preset creates a key that signs and verifies',
      (tester) async {
    final fake = await _pumpExplorer(tester, DevicePlatform.android,
        size: const Size(360, 740));

    await _go(tester, ExplorerDestination.keys);
    await _tapKey(tester, 'keys.preset.postQuantum');
    expect(
        find.byKey(const ValueKey('keys.unsupportedSelection')), findsNothing);
    await _tapKey(tester, 'keys.create');
    expect(find.byKey(const ValueKey('keys.result')), findsOneWidget);
    expect(fake.keyFor('explorer_a')!.algorithm, 'ML-DSA-65');

    await _go(tester, ExplorerDestination.sign);
    await _tapKey(tester, 'sign.run');
    await _tapKey(tester, 'sign.verify');
    expect(find.text('Signature is valid'), findsNWidgets(2));
    expect(find.text('Tampered message (one bit flipped) is rejected'),
        findsOneWidget);
  });

  testWidgets('a type the device cannot create is flagged and rejected',
      (tester) async {
    final fake = await _pumpExplorer(tester, DevicePlatform.macos);

    await _go(tester, ExplorerDestination.keys);
    // Take out the default first choice, then ask for P-384 alone.
    await _choose(tester, 'keys.keyTypes', 'ECDSA P-256');
    expect(
        find.textContaining('An empty list is invalidInput'), findsOneWidget);
    await _choose(tester, 'keys.keyTypes', 'ECDSA P-384');
    expect(find.byKey(const ValueKey('keys.unsupportedSelection')),
        findsOneWidget);
    await _tapKey(tester, 'keys.create');
    expect(fake.keyFor('explorer_a'), isNull);
    expect(find.textContaining('notSupported'), findsWidgets);

    // A second choice the device has makes the same request work.
    await _choose(tester, 'keys.keyTypes', 'ML-DSA-87');
    expect(
        find.byKey(const ValueKey('keys.unsupportedSelection')), findsNothing);
    expect(find.text('createKeys will create: ML-DSA-87'), findsOneWidget);
    expect(find.textContaining('It skips 1 earlier choice '), findsOneWidget);
    await _tapKey(tester, 'keys.create');
    expect(fake.keyFor('explorer_a')!.keyType, KeyType.mlDsa87);

    // A type that only signs is skipped when asked to decrypt classically.
    await _choose(tester, 'keys.decryptionAlgorithms', 'Classical');
    expect(find.byKey(const ValueKey('keys.unsupportedSelection')),
        findsOneWidget);
  });

  testWidgets(
      'Android hybrid EC: createKeys → sign → verify → decrypt round trip',
      (tester) async {
    final fake = await _pumpExplorer(tester, DevicePlatform.android,
        size: const Size(360, 740));

    await _go(tester, ExplorerDestination.keys);
    await _tapKey(tester, 'keys.preset.ecWithDecryption');
    await _tapKey(tester, 'keys.create');
    expect(find.byKey(const ValueKey('keys.result')), findsOneWidget);
    final key = fake.keyFor('explorer_a')!;
    expect(key.isRsa, isFalse);
    expect(key.decryptingKey, isNotNull);
    expect(find.text('isHybridMode: true'), findsOneWidget);

    await _go(tester, ExplorerDestination.sign);
    await _tapKey(tester, 'sign.run');
    expect(find.byKey(const ValueKey('sign.result')), findsOneWidget);
    await _tapKey(tester, 'sign.verify');
    // Against the returned key and against the createKeys key.
    expect(find.text('Signature is valid'), findsNWidgets(2));
    expect(find.text('Tampered message (one bit flipped) is rejected'),
        findsOneWidget);

    // Text mode with the hex signature format verifies too.
    await _choose(tester, 'sign.mode', 'createSignature (text)');
    await _choose(tester, 'sign.signatureFormat', 'hex');
    await _tapKey(tester, 'sign.run');
    await _tapKey(tester, 'sign.verify');
    expect(find.text('Signature is valid'), findsNWidgets(2));
    expect(fake.calls.map((c) => c.method),
        containsAll(['createSignature', 'createSignatureFromBytes']));

    await _go(tester, ExplorerDestination.decrypt);
    await _tapKey(tester, 'decrypt.encrypt');
    expect(find.text('ECIES (Android hybrid)'), findsOneWidget);
    await _tapKey(tester, 'decrypt.run');
    expect(find.text('Round trip OK: decryptedData equals the plaintext'),
        findsOneWidget);

    // The same ciphertext as hex, and as "raw" (base64 text).
    for (final format in ['hex', 'raw']) {
      await _choose(tester, 'decrypt.payloadFormat', format);
      await _tapKey(tester, 'decrypt.run');
      expect(find.text('Round trip OK: decryptedData equals the plaintext'),
          findsOneWidget,
          reason: format);
    }
  });

  testWidgets('Apple EC: Secure Enclave key signs and decrypts (Apple ECIES)',
      (tester) async {
    final fake = await _pumpExplorer(tester, DevicePlatform.ios,
        size: const Size(360, 740));

    await _go(tester, ExplorerDestination.keys);
    await _tapKey(tester, 'keys.create');
    expect(fake.keyFor('explorer_a')?.isRsa, isFalse);
    expect(find.text('isHybridMode: false'), findsOneWidget);

    await _go(tester, ExplorerDestination.sign);
    await _tapKey(tester, 'sign.run');
    await _tapKey(tester, 'sign.verify');
    expect(find.text('Signature is valid'), findsNWidgets(2));

    await _go(tester, ExplorerDestination.decrypt);
    await _tapKey(tester, 'decrypt.encrypt');
    expect(find.text('ECIES (Apple Secure Enclave)'), findsOneWidget);
    await _tapKey(tester, 'decrypt.run');
    expect(find.text('Round trip OK: decryptedData equals the plaintext'),
        findsOneWidget);
  });

  testWidgets('Security options affect key selection and copied calls',
      (tester) async {
    final fake = await _pumpExplorer(tester, DevicePlatform.ios);
    final state =
        tester.widget<ExplorerScope>(find.byType(ExplorerScope)).state;
    await _go(tester, ExplorerDestination.keys);
    await _tapKey(tester, 'keys.preset.rsaWithDecryption');
    expect(state.keys.selectionPreview?.$1, KeyType.rsa2048);
    await _tapKey(tester, 'keys.requireHardwareBacked');
    expect(find.byKey(const ValueKey('keys.unsupportedSelection')),
        findsOneWidget);
    await _choose(tester, 'keys.keyTypes', 'ECDSA P-256');
    expect(state.keys.selectionPreview?.$1, KeyType.ecdsaP256);
    await _tapKey(tester, 'keys.requireAuthentication');
    await _tapKey(tester, 'keys.unlockedDeviceRequired');
    await _tapKey(tester, 'keys.create');
    final key = fake.keyFor('explorer_a')!;
    expect(key.keyType, KeyType.ecdsaP256);
    expect(key.unlockedDeviceRequired, isTrue);
    expect(state.log.last!.snippet, contains('requireHardwareBacked: true'));
    expect(state.log.last!.snippet, contains('unlockedDeviceRequired: true'));

    await _go(tester, ExplorerDestination.decrypt);
    await _tapKey(tester, 'decrypt.encrypt');
    expect(state.decrypt.allowLegacyRsaPkcs1, isTrue);
    await _tapKey(tester, 'decrypt.allowLegacyRsaPkcs1');
    for (final method in ['decrypt', 'decryptBytes']) {
      if (method == 'decryptBytes') {
        await _choose(tester, 'decrypt.method', method);
      }
      await _tapKey(tester, 'decrypt.run');
      expect(fake.calls.last.method, method);
      final config = fake.calls.last.arguments['config'] as DecryptConfig;
      expect(config.allowLegacyRsaPkcs1, isFalse);
      expect(state.log.last!.snippet, contains('allowLegacyRsaPkcs1: false'));
    }
  });

  testWidgets('Apple RSA: OAEP with MGF1-SHA-256 decrypts', (tester) async {
    await _pumpExplorer(tester, DevicePlatform.macos);
    await _go(tester, ExplorerDestination.keys);
    await _tapKey(tester, 'keys.preset.rsaWithDecryption');
    await _tapKey(tester, 'keys.create');
    await _go(tester, ExplorerDestination.decrypt);
    await _tapKey(tester, 'decrypt.encrypt');
    expect(find.text('RSA-OAEP (Apple)'), findsOneWidget);
    await _tapKey(tester, 'decrypt.run');
    expect(find.text('Round trip OK: decryptedData equals the plaintext'),
        findsOneWidget);
  });

  testWidgets('Android attestation: report, and 129 bytes is invalidInput',
      (tester) async {
    await _pumpExplorer(tester, DevicePlatform.android);
    await _go(tester, ExplorerDestination.keys);
    await _tapKey(tester, 'keys.attestation.32');
    await _tapKey(tester, 'keys.create');
    expect(
      find.text('Local inspection (demo) — a real server issues the '
          'challenge and verifies'),
      findsOneWidget,
    );
    expect(find.text('Challenge matches'), findsOneWidget);
    expect(find.text('Attested key is the registered key'), findsOneWidget);
    expect(find.text('Copy chain as PEM'), findsOneWidget);

    await _tapKey(tester, 'keys.attestation.129');
    await _tapKey(tester, 'keys.create');
    expect(find.textContaining('(invalidInput)'), findsOneWidget);
    expect(find.byKey(const ValueKey('attestation.section')), findsNothing);
  });

  testWidgets('Errors: keyAlreadyExists and keyNotFound triggers',
      (tester) async {
    final fake = await _pumpExplorer(tester, DevicePlatform.android);
    await _go(tester, ExplorerDestination.errors);

    await _tapKey(tester, 'errors.keyAlreadyExists.run');
    expect(find.text('Got keyAlreadyExists, as expected.'), findsOneWidget);
    expect(fake.keyFor('explorer_errors'), isNull,
        reason: 'the scratch key is deleted again');

    await _tapKey(tester, 'errors.keyNotFound.run');
    expect(find.text('Got keyNotFound, as expected.'), findsOneWidget);

    await _tapKey(tester, 'errors.invalidInputEmptyPayload.run');
    expect(find.text('Got invalidInput, as expected.'), findsOneWidget);

    // Every code is listed.
    for (final code in BiometricError.values) {
      expect(find.byKey(ValueKey('errors.code.${code.name}')), findsOneWidget);
    }
  });

  testWidgets('Windows: EC and decrypt are disabled with explanations',
      (tester) async {
    await _pumpExplorer(tester, DevicePlatform.windows);
    await _go(tester, ExplorerDestination.keys);
    expect(find.text('RSA only on Windows'), findsOneWidget);
    expect(find.text('Not available on Windows'), findsOneWidget);
    await _tapKey(tester, 'keys.requireHardwareBacked');
    expect(find.byKey(const ValueKey('keys.unsupportedSelection')),
        findsOneWidget);

    await _go(tester, ExplorerDestination.decrypt);
    expect(find.byKey(const ValueKey('decrypt.unsupported')), findsOneWidget);
    expect(find.byKey(const ValueKey('decrypt.encrypt')), findsNothing);
    await _tapKey(tester, 'decrypt.anyway');
    expect(find.textContaining('(notAvailable)'), findsOneWidget);
  });

  testWidgets('Inventory: getKeyInfo, deleteKeys and confirmed deleteAllKeys',
      (tester) async {
    final fake = await _pumpExplorer(tester, DevicePlatform.android);
    await _go(tester, ExplorerDestination.keys);
    await _tapKey(tester, 'keys.create');

    await _go(tester, ExplorerDestination.inventory);
    await _tapKey(tester, 'inventory.refreshAll');
    expect(find.text('key present'), findsOneWidget);
    expect(find.text('no key'), findsNWidgets(3));

    await _tapKey(tester, 'inventory.exists.explorer_a');
    expect(find.text('true (checkValidity: true)'), findsOneWidget);

    await _tapKey(tester, 'inventory.delete.explorer_a');
    expect(fake.keyFor('explorer_a'), isNull);
    expect(fake.calls.last.method, 'deleteKeys');

    await _go(tester, ExplorerDestination.keys);
    await _tapKey(tester, 'keys.create');
    await _go(tester, ExplorerDestination.inventory);

    await _tapKey(tester, 'inventory.deleteAll');
    expect(find.text('Delete every key?'), findsOneWidget);
    await _tapKey(tester, 'inventory.deleteAll.confirm');
    expect(fake.aliases, isEmpty);
    expect(fake.calls.last.method, 'deleteAllKeys');
  });

  testWidgets('Inventory recovers from failed reads and incomplete deletion',
      (tester) async {
    final fake = await _pumpExplorer(tester, DevicePlatform.android);
    await _go(tester, ExplorerDestination.keys);
    await _tapKey(tester, 'keys.create');
    await _go(tester, ExplorerDestination.inventory);
    fake.storeUnavailable = true;
    for (final op in ['listAliases', 'refreshAll', 'exists.explorer_a']) {
      await _tapKey(tester, 'inventory.$op');
      expect(find.textContaining('notAvailable'), findsWidgets);
    }
    fake.storeUnavailable = false;
    await _tapKey(tester, 'inventory.refreshAll');
    expect(find.text('key present'), findsOneWidget);
    fake.deleteAllFails = true;
    await _tapKey(tester, 'inventory.deleteAll');
    await _tapKey(tester, 'inventory.deleteAll.confirm');
    expect(
        find.textContaining('Some keys could not be deleted'), findsOneWidget);
    expect(find.textContaining('Created in this session'), findsOneWidget);
    fake.deleteAllFails = false;
    await _tapKey(tester, 'inventory.deleteAll');
    await _tapKey(tester, 'inventory.deleteAll.confirm');
    expect(find.textContaining('Created in this session'), findsNothing);
  });

  testWidgets('Prompt passes the fallback label to simplePrompt',
      (tester) async {
    final fake = await _pumpExplorer(tester, DevicePlatform.android);
    await _go(tester, ExplorerDestination.prompt);
    await tester.enterText(
        find.descendant(
            of: find.byKey(const ValueKey('prompt.fallbackButtonText')),
            matching: find.byType(TextField)),
        'Other');
    await tester.pumpAndSettle();
    await _tapKey(tester, 'prompt.run');
    final config = fake.calls.last.arguments['config'] as SimplePromptConfig;
    expect(config.fallbackButtonText, 'Other');
    expect(config.allowDeviceCredentials, isFalse);
  });

  testWidgets('Call log copies a call as Dart', (tester) async {
    String? copied;
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      SystemChannels.platform,
      (call) async {
        if (call.method == 'Clipboard.setData') {
          copied = (call.arguments as Map)['text'] as String?;
        }
        return null;
      },
    );
    addTearDown(() => tester.binding.defaultBinaryMessenger
        .setMockMethodCallHandler(SystemChannels.platform, null));

    await _pumpExplorer(tester, DevicePlatform.android);
    await tester.tap(find.byTooltip('Call log'));
    await tester.pumpAndSettle();
    // The launch checks fill the log; this one may be below the fold.
    await _tap(tester, find.text('isDeviceLockSet'));
    await tester.ensureVisible(find.text('Copy as Dart'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Copy as Dart'));
    await tester.pump();
    expect(copied, contains('return BiometricSignature().isDeviceLockSet();'));
    // Let the confirmation snack bar time out.
    await tester.pump(const Duration(seconds: 3));
    await tester.pumpAndSettle();
  });
}

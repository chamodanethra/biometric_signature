import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/attestation.dart';
import 'package:examples_shared/ui.dart';
import 'package:flutter/material.dart';

import '../state/controllers.dart';
import '../state/explorer_state.dart';
import '../state/result_fields.dart';
import '../widgets/alias_picker.dart';
import '../widgets/form_widgets.dart';
import '../widgets/result_card.dart';

/// `createKeys` with every argument.
class KeysScreen extends StatelessWidget {
  /// Creates the screen.
  const KeysScreen({super.key});

  @override
  Widget build(BuildContext context) {
    final state = ExplorerScope.of(context);
    final c = state.keys;
    return ListenableBuilder(
      listenable: Listenable.merge([state, c]),
      builder: (context, _) {
        final platform = state.platform;
        final caps = state.capabilities;
        final busy = c.isBusy(KeysController.createOp);
        final previewType = c.selectionPreview?.$1;
        return ScreenList(
          children: [
            const ScreenIntro(
              'createKeys generates a key pair under an alias and returns '
              'its public key. Send that to your server. Tags show which '
              'platforms honour each option.',
            ),
            UnexpectedErrorBanner(controller: c),
            const SectionCard(title: 'Alias', child: AliasPicker()),
            SectionCard(
              title: 'Presets',
              subtitle: 'Fill the form with a common combination',
              child: Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  for (final p in KeyPreset.values)
                    ActionChip(
                      key: ValueKey('keys.preset.${p.name}'),
                      label: Text(p.label),
                      onPressed: busy ? null : () => c.applyPreset(p),
                    ),
                ],
              ),
            ),
            SectionCard(
              title: 'Key',
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  if (!caps.supportsEcKeys)
                    const CapabilityBanner(
                      title: 'RSA only on Windows',
                      message: 'Windows Hello keys are RSA-2048. Every '
                          'other type is unsupported here, and Windows no '
                          'longer creates an RSA key for a P-256 request: '
                          'a list has to name RSA-2048 to work.',
                    ),
                  OrderedChoice<KeyType>(
                    key: const ValueKey('keys.keyTypes'),
                    name: 'config.keyTypes',
                    platforms: allPlatforms,
                    values: KeyType.values,
                    selected: c.keyTypes,
                    labelOf: keyTypeLabel,
                    onChanged:
                        busy ? null : (v) => c.update(() => c.keyTypes = v),
                    description: c.keyTypes.isEmpty
                        ? 'An empty list is invalidInput. Tap the types in '
                            'your order of preference.'
                        : 'In order of preference: createKeys creates the '
                            'first one this device supports. First choice: '
                            '${_keyTypeHelp(platform, c.keyTypes.first)}',
                  ),
                  _SelectionPreview(controller: c),
                  EnumChoice<KeyFormat>(
                    key: const ValueKey('keys.keyFormat'),
                    name: 'keyFormat',
                    platforms: allPlatforms,
                    values: KeyFormat.values,
                    selected: c.keyFormat,
                    onChanged:
                        busy ? null : (v) => c.update(() => c.keyFormat = v),
                    description: '${_keyFormatHelp(c.keyFormat)} '
                        'publicKeyBytes is always returned. '
                        '${previewType == null ? '' : _publicKeyBytesLayout(platform, previewType)}',
                  ),
                ],
              ),
            ),
            SectionCard(
              title: 'Access control',
              subtitle: 'CreateKeysConfig booleans',
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  OptionSwitch(
                    key: const ValueKey('keys.requireAuthentication'),
                    name: 'requireAuthentication',
                    platforms: mobileAndMac,
                    value: c.requireAuthentication,
                    description: 'false creates a silent device key: signing '
                        'and decryption never prompt. It proves possession '
                        'of the device, not user presence.',
                    onChanged: busy
                        ? null
                        : (v) => c.update(() => c.requireAuthentication = v),
                  ),
                  if (!c.requireAuthentication)
                    CapabilityBanner(
                      title: 'Silent key',
                      kind: StatusKind.warning,
                      message: 'enforceBiometric, useDeviceCredentials and '
                          'setInvalidatedByBiometricEnrollment are ignored for '
                          'a key without user authentication, and '
                          'authenticationType reports unknown.'
                          '${caps.silentKeysPrompt ? ' Windows Hello still '
                              'prompts for every use.' : ''}',
                    ),
                  OptionSwitch(
                    key: const ValueKey('keys.requireHardwareBacked'),
                    name: 'requireHardwareBacked',
                    platforms: allPlatforms,
                    value: c.requireHardwareBacked,
                    description: 'Require hardware backing for the signing '
                        'key and any Android wrapping key. iOS and macOS skip '
                        'RSA. Windows Hello returns notSupported.',
                    onChanged: busy
                        ? null
                        : (v) => c.update(() => c.requireHardwareBacked = v),
                  ),
                  OptionSwitch(
                    key: const ValueKey('keys.unlockedDeviceRequired'),
                    name: 'unlockedDeviceRequired',
                    platforms: mobileAndMac,
                    value: c.unlockedDeviceRequired,
                    description: 'Only use the key while the device is '
                        'unlocked. Requires Android 9 or later, and a screen '
                        'lock on Android 12 to 14. On iOS and macOS this '
                        'restricts silent keys.',
                    onChanged: busy
                        ? null
                        : (v) => c.update(() => c.unlockedDeviceRequired = v),
                  ),
                  OptionSwitch(
                    key: const ValueKey('keys.enforceBiometric'),
                    name: 'enforceBiometric',
                    platforms: mobileAndMac,
                    value: c.enforceBiometric,
                    description: 'Prompt once while creating the key, so '
                        'creation proves a biometric is enrolled and works.',
                    onChanged: busy
                        ? null
                        : (v) => c.update(() => c.enforceBiometric = v),
                  ),
                  OptionSwitch(
                    key: const ValueKey('keys.useDeviceCredentials'),
                    name: 'useDeviceCredentials',
                    platforms: mobileAndMac,
                    value: c.useDeviceCredentials,
                    description: 'Allow a device PIN, pattern or passcode. '
                        'Keys accepting it on Android 11+, iOS and macOS can '
                        'survive enrollment changes. Older Android versions '
                        'ignore this option.',
                    onChanged: busy
                        ? null
                        : (v) => c.update(() => c.useDeviceCredentials = v),
                  ),
                  OptionSwitch(
                    key: const ValueKey(
                        'keys.setInvalidatedByBiometricEnrollment'),
                    name: 'setInvalidatedByBiometricEnrollment',
                    platforms: mobileAndMac,
                    value: c.setInvalidatedByBiometricEnrollment,
                    description: 'Bind biometric-only keys to enrollment. '
                        'Android invalidates on new enrollment or removal of '
                        'all biometrics. Android 6 always applies this policy.',
                    onChanged: busy
                        ? null
                        : (v) => c.update(
                            () => c.setInvalidatedByBiometricEnrollment = v),
                  ),
                  OrderedChoice<DecryptionAlgorithm>(
                    key: const ValueKey('keys.decryptionAlgorithms'),
                    name: 'decryptionAlgorithms',
                    platforms: mobileAndMac,
                    values: DecryptionAlgorithm.values,
                    selected: c.decryptionAlgorithms,
                    labelOf: decryptionAlgorithmLabel,
                    onChanged: busy
                        ? null
                        : (v) => c.update(() => c.decryptionAlgorithms = v),
                    description: 'In order of preference; none asks for a '
                        'key that signs. Classical is RSA-OAEP for RSA keys '
                        'and ECIES for P-256 keys (on Android a separate '
                        'software key, hybrid mode); P-384 and ML-DSA keys '
                        'can\'t do it. X-Wing adds a post-quantum decryption '
                        'key beside any signing key, opened through HPKE; '
                        'the alias then decrypts nothing else. A key type '
                        'that can\'t decrypt as asked is skipped. iOS/macOS '
                        'RSA and P-256 keys decrypt classically even when '
                        'not asked to.',
                  ),
                  if (platform == DevicePlatform.android &&
                      c.selectionPreview ==
                          (KeyType.ecdsaP256, DecryptionAlgorithm.classical))
                    const CapabilityBanner(
                      title: 'Hybrid mode prompts at creation',
                      message: 'Creating a hybrid EC key shows a prompt even '
                          'without enforceBiometric (two with it): the '
                          'decryption key is wrapped by an auth-bound '
                          'keystore key.',
                    ),
                  OptionSwitch(
                    key: const ValueKey('keys.failIfExists'),
                    name: 'failIfExists',
                    platforms: allPlatforms,
                    value: c.failIfExists,
                    description: 'Return keyAlreadyExists instead of silently '
                        'replacing the key under this alias.',
                    onChanged:
                        busy ? null : (v) => c.update(() => c.failIfExists = v),
                  ),
                ],
              ),
            ),
            SectionCard(
              title: 'Prompt text',
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  ArgTextField(
                    name: 'promptMessage',
                    platforms: allPlatforms,
                    controller: c.promptMessage,
                    helper: 'Title (Android) or reason (iOS/macOS/Windows) '
                        'of any prompt shown while creating the key.',
                  ),
                  ArgTextField(
                    name: 'config.promptSubtitle',
                    platforms: androidOnly,
                    controller: c.promptSubtitle,
                  ),
                  ArgTextField(
                    name: 'config.promptDescription',
                    platforms: androidOnly,
                    controller: c.promptDescription,
                  ),
                  ArgTextField(
                    name: 'config.cancelButtonText',
                    platforms: mobileAndMac,
                    controller: c.cancelButtonText,
                    hint: 'null → "Cancel" / system default',
                    helper: 'iOS/macOS only prompt at creation with '
                        'enforceBiometric.',
                  ),
                  ArgTextField(
                    name: 'config.fallbackButtonText',
                    platforms: mobileAndMac,
                    controller: c.fallbackButtonText,
                    helper: 'Only used for biometric-only prompts.',
                  ),
                ],
              ),
            ),
            _AttestationOptions(controller: c, busy: busy),
            Align(
              alignment: Alignment.centerRight,
              child: RunButton(
                key: const ValueKey('keys.create'),
                label: 'createKeys',
                icon: Icons.key,
                busy: busy,
                onPressed: c.create,
              ),
            ),
            if (c.result != null) _KeyResult(controller: c),
            if (c.verifyingAttestation)
              const SectionCard(
                title: 'Attestation',
                child: Row(
                  children: [
                    SizedBox.square(
                      dimension: 20,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    ),
                    SizedBox(width: 12),
                    Expanded(child: Text('Verifying the chain locally…')),
                  ],
                ),
              ),
            if (c.report != null) AttestationSection(report: c.report!),
          ],
        );
      },
    );
  }

  static String _keyTypeHelp(DevicePlatform platform, KeyType t) {
    const mlDsa = 'Signs with pure ML-DSA and an empty context string. It '
        'only decrypts through an X-Wing key beside it.';
    return switch (platform) {
      DevicePlatform.android => switch (t) {
          KeyType.rsa2048 =>
            'RSA-2048 in the Android keystore (TEE or StrongBox); signs '
                'with PKCS#1 v1.5 / SHA-256, and decrypts (OAEP) when '
                'created to.',
          KeyType.ecdsaP256 =>
            'EC P-256 in the TEE or StrongBox; signs with ECDSA / SHA-256. '
                'Classical decryption adds a separate ECIES key (hybrid '
                'mode).',
          KeyType.rsa3072 =>
            'RSA-3072 in the TEE, never StrongBox (which only holds '
                'RSA-2048); signs with PKCS#1 v1.5 / SHA-256, and decrypts '
                '(OAEP) when created to.',
          KeyType.ecdsaP384 =>
            'EC P-384 in the TEE, never StrongBox (which only holds '
                'P-256); signs with ECDSA / SHA-384. It cannot decrypt.',
          KeyType.mlDsa65 ||
          KeyType.mlDsa87 =>
            'A post-quantum key in the TEE: Android 17+ on devices with '
                'KeyMint 5. $mlDsa',
        },
      DevicePlatform.ios || DevicePlatform.macos => switch (t) {
          KeyType.rsa2048 ||
          KeyType.rsa3072 =>
            'A software ${keyTypeLabel(t)} key wrapped by a Secure '
                'Enclave key. It signs (PKCS#1 v1.5 / SHA-256) and decrypts '
                '(OAEP SHA-256).',
          KeyType.ecdsaP256 =>
            'A Secure Enclave P-256 key. It signs (ECDSA / SHA-256) and '
                'decrypts (Apple ECIES).',
          KeyType.ecdsaP384 =>
            'Not supported: the Secure Enclave only holds P-256 keys.',
          KeyType.mlDsa65 ||
          KeyType.mlDsa87 =>
            'A post-quantum Secure Enclave key (${platform.label} 26+). '
                '$mlDsa',
        },
      DevicePlatform.windows => t == KeyType.rsa2048
          ? 'RSA-2048, the one type Windows Hello creates.'
          : 'Not supported: Windows Hello only creates RSA-2048 keys.',
      DevicePlatform.other => 'Not supported on this platform.',
    };
  }

  static String _keyFormatHelp(KeyFormat f) => switch (f) {
        KeyFormat.base64 => 'publicKey is the base64 SubjectPublicKeyInfo '
            '(SPKI) DER.',
        KeyFormat.pem => 'publicKey is SPKI DER in PEM armour '
            '(-----BEGIN PUBLIC KEY-----).',
        KeyFormat.hex => 'publicKey is the SPKI DER in hex.',
        KeyFormat.raw => 'raw: publicKey is still the base64 SPKI string; '
            'use publicKeyBytes for bytes.',
      };

  static String _publicKeyBytesLayout(DevicePlatform p, KeyType t) {
    if (p == DevicePlatform.ios || p == DevicePlatform.macos) {
      final layout = switch (t) {
        KeyType.ecdsaP256 ||
        KeyType.ecdsaP384 =>
          'the X9.63 uncompressed point 04|X|Y (65 bytes)',
        KeyType.rsa2048 || KeyType.rsa3072 => 'a PKCS#1 RSAPublicKey',
        KeyType.mlDsa65 => 'the raw ML-DSA-65 key (1952 bytes)',
        KeyType.mlDsa87 => 'the raw ML-DSA-87 key (2592 bytes)',
      };
      return 'On ${p.label} it is $layout, not SPKI. Verify against '
          'publicKey.';
    }
    return 'On ${p.label} it is the same SPKI DER as publicKey.';
  }
}

/// What `createKeys` will pick from the two lists, as far as the Device
/// screen's support checks can tell.
class _SelectionPreview extends StatelessWidget {
  const _SelectionPreview({required this.controller});

  final KeysController controller;

  @override
  Widget build(BuildContext context) {
    final c = controller;
    if (c.keyTypes.isEmpty) return const SizedBox.shrink();
    if (!c.selectionKnown) {
      return const CheckRow(
        kind: StatusKind.info,
        title: 'What will be created is the device\'s call',
        detail: 'Run the checks on the Device screen to preview it here.',
      );
    }
    final selection = c.selectionPreview;
    if (selection == null) {
      if (c.requireHardwareBacked &&
          (c.state.platform.isApple ||
              c.state.platform == DevicePlatform.windows)) {
        return CapabilityBanner(
          key: const ValueKey('keys.unsupportedSelection'),
          title: 'No hardware-backed key matches this request',
          message: c.state.platform.isApple
              ? 'Choose a supported Secure Enclave key. RSA uses a '
                  'software key on this device.'
              : 'Windows Hello cannot confirm hardware backing. '
                  'createKeys returns notSupported.',
        );
      }
      // Still creatable: it shows the notSupported result an app has to
      // handle.
      return CapabilityBanner(
        key: const ValueKey('keys.unsupportedSelection'),
        title: 'Nothing in these lists can be created on this device',
        message: c.decryptionAlgorithms.isEmpty
            ? 'supportedKeyTypes has none of the chosen types, so '
                'createKeys returns notSupported and leaves any existing '
                'key under the alias in place.'
            : 'No chosen key type is supported here together with a '
                'chosen decryption algorithm, so createKeys returns '
                'notSupported and leaves any existing key under the alias '
                'in place. It never creates a signing-only key instead.',
      );
    }
    final (type, algorithm) = selection;
    final skipped = c.keyTypes.indexOf(type);
    final label = '${keyTypeLabel(type)}'
        '${algorithm == null ? '' : ' with ${decryptionAlgorithmLabel(algorithm)} decryption'}';
    if (c.state.platform == DevicePlatform.android &&
        (c.requireHardwareBacked || c.unlockedDeviceRequired)) {
      return CheckRow(
        key: const ValueKey('keys.selectionPreview'),
        kind: StatusKind.info,
        title: 'Android may create $label',
        detail: 'Android checks the requested policy during creation. '
            'Use a fresh alias to protect existing keys.',
      );
    }
    return CheckRow(
      key: const ValueKey('keys.selectionPreview'),
      kind: StatusKind.info,
      title: 'createKeys will create: $label',
      detail: skipped == 0
          ? 'The first choice works on this device.'
          : 'It skips $skipped earlier choice${skipped == 1 ? '' : 's'} '
              'that cannot meet the request.',
    );
  }
}

class _AttestationOptions extends StatelessWidget {
  const _AttestationOptions({required this.controller, required this.busy});

  final KeysController controller;
  final bool busy;

  @override
  Widget build(BuildContext context) {
    final c = controller;
    final state = c.state;
    final platform = state.platform;
    final windows = platform == DevicePlatform.windows;
    final android = platform == DevicePlatform.android;
    String label(int n) => switch (n) {
          0 => 'none',
          129 => '129 bytes (too long)',
          _ => '$n bytes',
        };
    return SectionCard(
      title: 'Hardware key attestation',
      subtitle: 'config.attestationChallenge (Uint8List, 1–128 bytes)',
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          const FieldLabel('config.attestationChallenge',
              platforms: androidOnly),
          const SizedBox(height: 8),
          if (windows)
            const CapabilityBanner(
              title: 'Not available on Windows',
              message: 'Windows key attestation is not implemented; a '
                  'challenge makes createKeys return notSupported. The Errors '
                  'screen has a one-tap trigger for that.',
            )
          else if (!android)
            CapabilityBanner(
              title: 'Android only',
              message: 'Apple has no public API to attest a single Secure '
                  'Enclave key. On ${platform.label} any challenge makes '
                  'createKeys return notSupported without touching existing '
                  'keys — pick a length to see it.',
            )
          else
            const Text(
              'A real server issues a random, single-use challenge and '
              'verifies the returned chain (leaf first) up to Google\'s '
              'roots. Here the Explorer makes the challenge itself. Needs '
              'Android 7+; if StrongBox fails the plugin retries in the TEE. '
              'In hybrid mode only the signing key is attested.',
            ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              for (final n in attestationChallengeLengths)
                ChoiceChip(
                  key: ValueKey('keys.attestation.$n'),
                  label: Text(label(n)),
                  selected: c.attestationLength == n,
                  onSelected: busy || (windows && n != 0)
                      ? null
                      : (_) => c.update(() => c.attestationLength = n),
                ),
            ],
          ),
          if (c.attestationLength == 129) ...[
            const SizedBox(height: 8),
            const Text('129 bytes is over the limit: createKeys returns '
                'invalidInput before touching any key.'),
          ],
        ],
      ),
    );
  }
}

class _KeyResult extends StatelessWidget {
  const _KeyResult({required this.controller});

  final KeysController controller;

  @override
  Widget build(BuildContext context) {
    final c = controller;
    final state = c.state;
    final r = c.result!;
    final platform = state.platform;
    final ok = isSuccessCode(r.code);
    return ResultCard(
      key: const ValueKey('keys.result'),
      title: 'KeyCreationResult',
      subtitle: 'keyAlias: ${c.resultAlias?.label}',
      result: r,
      children: [
        if (r.publicKey != null)
          PublicKeySummary(publicKey: r.publicKey!, label: 'publicKey'),
        if (r.decryptingPublicKey != null)
          PublicKeySummary(
            publicKey: r.decryptingPublicKey!,
            label: 'decryptingPublicKey',
          ),
        if (r.publicKeyBytes != null)
          CheckRow(
            kind: StatusKind.info,
            title: 'publicKeyBytes on ${platform.label}',
            detail: KeysScreen._publicKeyBytesLayout(
              platform,
              r.keyType ?? KeyType.rsa2048,
            ),
          ),
        if (r.isHybridMode != null)
          CheckRow(
            kind: StatusKind.info,
            title: 'isHybridMode: ${r.isHybridMode}',
            detail: r.isHybridMode!
                ? 'Separate keys: the keystore key signs, a software EC key '
                    '(wrapped by a keystore AES key) decrypts. Encrypt to '
                    'decryptingPublicKey.'
                : 'One key signs and, where the platform allows, decrypts. '
                    'Encrypt to publicKey.',
          ),
        if (r.authenticationType != null)
          AuthTypeNote(
            type: r.authenticationType,
            silentKey: c.resultConfig?.requireAuthentication == false,
          ),
        if (ok) ...[
          const SizedBox(height: 12),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              OutlinedButton.icon(
                onPressed: () => state.goTo(ExplorerDestination.sign),
                icon: const Icon(Icons.draw_outlined),
                label: const Text('Sign with it'),
              ),
              if (state.capabilities.supportsDecrypt)
                OutlinedButton.icon(
                  onPressed: () => state.goTo(ExplorerDestination.decrypt),
                  icon: const Icon(Icons.lock_open_outlined),
                  label: const Text('Decrypt with it'),
                ),
            ],
          ),
        ],
      ],
    );
  }
}

/// A locally inspected attestation report, clearly labelled as a demo.
class AttestationSection extends StatelessWidget {
  /// Creates the section.
  const AttestationSection({super.key, required this.report, this.note});

  /// The report.
  final AttestationReport report;

  /// Extra caveat shown in the banner.
  final String? note;

  @override
  Widget build(BuildContext context) {
    return Column(
      key: const ValueKey('attestation.section'),
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        CapabilityBanner(
          title: 'Local inspection (demo) — a real server issues the '
              'challenge and verifies',
          kind: StatusKind.warning,
          message: 'The app never decides whether its own key is trusted. '
              'This runs the same checks a server would, against Google\'s '
              'attestation roots (fetched $googleRootsFetchedOn), so you can '
              'see what the chain proves. Revocation is not checked.'
              '${note == null ? '' : '\n\n$note'}',
        ),
        const SizedBox(height: 12),
        AttestationReportView(report: report),
        if (report.certificates.isEmpty && report.chain.isNotEmpty)
          Align(
            alignment: Alignment.centerLeft,
            child: TextButton.icon(
              onPressed: () => copyToClipboard(context, report.chainPem,
                  what: 'Certificate chain'),
              icon: const Icon(Icons.copy),
              label: const Text('Copy chain as PEM'),
            ),
          ),
      ],
    );
  }
}

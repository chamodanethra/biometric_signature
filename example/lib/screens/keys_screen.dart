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
        return ScreenList(
          children: [
            const ScreenIntro(
              'createKeys generates a hardware-backed key pair under an '
              'alias and returns its public key — send that to your server. '
              'Every argument is below; tags show which platforms honour '
              'each one.',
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
                      message: 'Windows Hello keys are RSA-2048: ecdsa '
                          'creates one too and the other types are '
                          'rejected, so only RSA is offered here.',
                    ),
                  EnumChoice<SignatureType>(
                    key: const ValueKey('keys.signatureType'),
                    name: 'config.signatureType',
                    platforms: mobileAndMac,
                    values: SignatureType.values,
                    selected: c.signatureType,
                    labelOf: signatureTypeLabel,
                    isEnabled: (v) =>
                        v == SignatureType.rsa || caps.supportsEcKeys,
                    onChanged: busy
                        ? null
                        : (v) => c.update(() => c.signatureType = v),
                    description: _signatureTypeHelp(platform, c.signatureType),
                  ),
                  // Still selectable: creating it shows the notSupported
                  // result an app has to handle.
                  if (state.device.signatureTypeSupport[c.signatureType] ==
                      false)
                    CapabilityBanner(
                      key: const ValueKey('keys.unsupportedType'),
                      title: '${signatureTypeLabel(c.signatureType)} is not '
                          'supported on this device',
                      message: 'isSignatureTypeSupported returned false, so '
                          'createKeys returns notSupported and leaves any '
                          'existing key under the alias in place.',
                    ),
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
                        '${_publicKeyBytesLayout(platform, c.signatureType)}',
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
                    description: 'Allow the device PIN, pattern or passcode '
                        'instead of a biometric when the key is used. On '
                        'iOS/macOS such a key survives enrollment changes.',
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
                    description: 'Adding or removing a fingerprint or face '
                        'permanently invalidates the key (keyInvalidated). '
                        'Defaults to true.',
                    onChanged: busy
                        ? null
                        : (v) => c.update(
                            () => c.setInvalidatedByBiometricEnrollment = v),
                  ),
                  OptionSwitch(
                    key: const ValueKey('keys.enableDecryption'),
                    name: 'enableDecryption',
                    platforms: androidOnly,
                    value: c.enableDecryption,
                    description: 'Android: allow decrypt(). With ECDSA P-256 '
                        'this is hybrid mode (a separate software EC key '
                        'for ECIES); with RSA, OAEP. iOS/macOS RSA and '
                        'P-256 keys always decrypt. P-384 and ML-DSA keys '
                        'only sign.',
                    onChanged: busy
                        ? null
                        : (v) => c.update(() => c.enableDecryption = v),
                  ),
                  if (c.enableDecryption &&
                      !signatureTypeDecrypts(c.signatureType))
                    CapabilityBanner(
                      key: const ValueKey('keys.cannotDecrypt'),
                      title: '${signatureTypeLabel(c.signatureType)} keys '
                          'cannot decrypt',
                      message: 'createKeys returns invalidInput for '
                          'enableDecryption with this type.',
                    ),
                  if (platform == DevicePlatform.android &&
                      c.enableDecryption &&
                      c.signatureType == SignatureType.ecdsa)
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

  static String _signatureTypeHelp(DevicePlatform platform, SignatureType t) {
    const mlDsa = 'Signs with pure ML-DSA and an empty context string. It '
        'cannot decrypt.';
    return switch (platform) {
      DevicePlatform.android => switch (t) {
          SignatureType.rsa =>
            'RSA-2048 in the Android keystore (TEE or StrongBox); signs '
                'with PKCS#1 v1.5 / SHA-256, and decrypts (OAEP) with '
                'enableDecryption.',
          SignatureType.ecdsa =>
            'EC P-256 in the TEE or StrongBox; signs with ECDSA / SHA-256. '
                'enableDecryption adds a separate ECIES key (hybrid mode).',
          SignatureType.rsa3072 =>
            'RSA-3072 in the TEE, never StrongBox (which only holds '
                'RSA-2048); signs with PKCS#1 v1.5 / SHA-256, and decrypts '
                '(OAEP) with enableDecryption.',
          SignatureType.ecdsaP384 =>
            'EC P-384 in the TEE, never StrongBox (which only holds '
                'P-256); signs with ECDSA / SHA-384. It cannot decrypt.',
          SignatureType.mlDsa65 ||
          SignatureType.mlDsa87 =>
            'A post-quantum key in the TEE: Android 17+ on devices with '
                'KeyMint 5. $mlDsa',
        },
      DevicePlatform.ios || DevicePlatform.macos => switch (t) {
          SignatureType.rsa ||
          SignatureType.rsa3072 =>
            'A software ${signatureTypeLabel(t)} key wrapped by a Secure '
                'Enclave key. It signs (PKCS#1 v1.5 / SHA-256) and decrypts '
                '(OAEP SHA-256).',
          SignatureType.ecdsa =>
            'A Secure Enclave P-256 key. It signs (ECDSA / SHA-256) and '
                'decrypts (Apple ECIES).',
          SignatureType.ecdsaP384 =>
            'Not supported: the Secure Enclave only holds P-256 keys.',
          SignatureType.mlDsa65 ||
          SignatureType.mlDsa87 =>
            'A post-quantum Secure Enclave key (${platform.label} 26+). '
                '$mlDsa',
        },
      DevicePlatform.windows =>
        'Windows Hello always creates RSA-2048 keys: ecdsa creates one '
            'too, and the other types are rejected.',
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

  static String _publicKeyBytesLayout(DevicePlatform p, SignatureType t) {
    if (p == DevicePlatform.ios || p == DevicePlatform.macos) {
      final layout = switch (t) {
        SignatureType.ecdsa ||
        SignatureType.ecdsaP384 =>
          'the X9.63 uncompressed point 04|X|Y (65 bytes)',
        SignatureType.rsa || SignatureType.rsa3072 => 'a PKCS#1 RSAPublicKey',
        SignatureType.mlDsa65 => 'the raw ML-DSA-65 key (1952 bytes)',
        SignatureType.mlDsa87 => 'the raw ML-DSA-87 key (2592 bytes)',
      };
      return 'On ${p.label} it is $layout, not SPKI. Verify against '
          'publicKey.';
    }
    return 'On ${p.label} it is the same SPKI DER as publicKey.';
  }

  /// The type of a key that reported [algorithm], for the layouts above.
  static SignatureType _typeOfAlgorithm(String? algorithm) {
    final upper = algorithm?.toUpperCase() ?? '';
    if (upper.startsWith('ML-DSA-87')) return SignatureType.mlDsa87;
    if (upper.startsWith('ML-DSA')) return SignatureType.mlDsa65;
    return upper.startsWith('EC') ? SignatureType.ecdsa : SignatureType.rsa;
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
              KeysScreen._typeOfAlgorithm(r.algorithm),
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

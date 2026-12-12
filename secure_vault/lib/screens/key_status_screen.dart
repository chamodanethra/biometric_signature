import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/crypto.dart';
import 'package:examples_shared/ui.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart' show PlatformException;

import '../app.dart';
import '../client/vault_controller.dart';
import '../client/vault_key_manager.dart';
import '../models/sealed_item.dart';
import '../models/vault_key_record.dart';
import '../widgets/common.dart';

class _KeyStatus {
  const _KeyStatus(this.health, this.existsAndValid, this.xWingSupported);

  final KeyHealth health;
  final bool existsAndValid;
  final bool xWingSupported;
}

/// The vault key as the plugin reports it, next to what the server
/// registered; re-provisioning lives here.
class KeyStatusScreen extends StatefulWidget {
  /// Creates the screen.
  const KeyStatusScreen({super.key});

  @override
  State<KeyStatusScreen> createState() => _KeyStatusScreenState();
}

class _KeyStatusScreenState extends State<KeyStatusScreen> {
  Future<_KeyStatus?>? _status;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _status ??= _load();
  }

  Future<_KeyStatus?> _load() async {
    final controller = AppScope.read(context);
    final health = await controller.refreshKeyHealth();
    if (controller.keyState == VaultKeyState.unavailable) return null;
    final existsAndValid = await controller.keys.existsAndValid();
    final xWingSupported = await controller.keys.isXWingSupported();
    return _KeyStatus(health, existsAndValid, xWingSupported);
  }

  // A block body: setState asserts that its callback doesn't return the
  // future it assigns.
  void _refresh() => setState(() {
        _status = _load();
      });

  /// Re-provisions with the same key type, or moves the vault to [choice].
  Future<void> _reprovision({VaultKeyChoice? choice}) async {
    final controller = AppScope.read(context);
    final messenger = ScaffoldMessenger.of(context);
    final ok = await confirmAction(
      context,
      title: choice == VaultKeyChoice.xWing
          ? 'Move the vault to a post-quantum key?'
          : 'Re-provision the vault key?',
      message: choice == VaultKeyChoice.xWing
          ? 'deleteKeys(keyAlias: "vault"), then createKeys with '
              'decryptionAlgorithm: xWing and a new registration. The '
              'server re-seals its secrets to the new key with HPKE, and '
              'from then on refuses a classical key for this device. '
              'Nothing sealed to the old key can be carried over: notes and '
              'shared items that exist only here become unreadable forever, '
              'so reveal and save what you need first. Anything already '
              'sent under the old key stays exposed to whoever recorded it; '
              'rotate those secrets at their source.'
          : 'deleteKeys(keyAlias: "vault"), then createKeys and a new '
              'registration. The server re-seals its secrets to the new key. '
              'Notes and shared items sealed to the old key become unreadable '
              'forever.',
      confirmLabel:
          choice == VaultKeyChoice.xWing ? 'Move to X-Wing' : 'Re-provision',
    );
    if (!ok) return;
    final outcome = await controller.reprovision(choice: choice);
    showSnack(
        messenger,
        switch (outcome) {
          Provisioned(
            :final generation,
            :final itemsReceived,
            :final syncError
          ) =>
            syncError == null
                ? 'Generation $generation registered; $itemsReceived server '
                    'secrets re-sealed.'
                : 'Generation $generation registered, but the sync failed: '
                    '$syncError',
          KeyCreationFailed(:final code) =>
            'Key creation failed: ${guidanceFor(code).title} (${code.name}).',
          KeyBindingFailed(:final code) =>
            'The new key was not confirmed: ${guidanceFor(code).title} '
                '(${code.name}). Re-provision to try again.',
          RegistrationFailed(:final message) => 'Registration failed: $message',
        });
    if (mounted) _refresh();
  }

  @override
  Widget build(BuildContext context) {
    final controller = AppScope.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Vault key'),
        actions: [
          IconButton(
            icon: const Icon(Icons.refresh),
            tooltip: 'Check again',
            onPressed: _refresh,
          ),
        ],
      ),
      body: ListenableBuilder(
        listenable: controller,
        builder: (context, _) => FutureBuilder<_KeyStatus?>(
          future: _status,
          builder: (context, snapshot) {
            if (snapshot.connectionState != ConnectionState.done) {
              return const Center(child: CircularProgressIndicator());
            }
            if (snapshot.hasError && snapshot.error is! PlatformException) {
              return Center(child: Text('${snapshot.error}'));
            }
            final status = snapshot.data;
            if (status == null ||
                controller.keyState == VaultKeyState.unavailable) {
              return PageBody(children: [
                KeyUnavailableBanner(onRetry: _refresh),
                _registrationCard(controller),
              ]);
            }
            return PageBody(children: [
              _healthCard(controller, status),
              _infoCard(status.health.info),
              _registrationCard(controller),
              if (controller.record != null)
                SectionCard(
                  title: 'On ${controller.platform.label}',
                  child: Text(VaultKeyManager.expectedSchemeSummary(
                      controller.platform, controller.record!.choice)),
                ),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  FilledButton.icon(
                    onPressed: controller.busy == null &&
                            (status.xWingSupported ||
                                controller.record?.choice !=
                                    VaultKeyChoice.xWing)
                        ? _reprovision
                        : null,
                    icon: const Icon(Icons.autorenew),
                    label: Text(controller.busy ?? 'Re-provision vault key'),
                  ),
                  // The migration path for a vault created with a classical
                  // key: a new key, not a conversion.
                  if (status.xWingSupported &&
                      controller.record != null &&
                      controller.record!.choice != VaultKeyChoice.xWing)
                    FilledButton.tonalIcon(
                      key: const ValueKey('keyStatus.moveToXWing'),
                      onPressed: controller.busy == null
                          ? () => _reprovision(choice: VaultKeyChoice.xWing)
                          : null,
                      icon: const Icon(Icons.shield_outlined),
                      label: const Text('Move to a post-quantum key'),
                    ),
                  OutlinedButton.icon(
                    onPressed: _refresh,
                    icon: const Icon(Icons.refresh),
                    label: const Text('Check again'),
                  ),
                ],
              ),
            ]);
          },
        ),
      ),
    );
  }

  Widget _healthCard(VaultController controller, _KeyStatus status) {
    final health = status.health;
    final kind = switch (controller.keyState) {
      VaultKeyState.healthy => StatusKind.success,
      VaultKeyState.replaced ||
      VaultKeyState.unavailable ||
      VaultKeyState.legacyRsa =>
        StatusKind.warning,
      VaultKeyState.invalidated || VaultKeyState.missing => StatusKind.danger,
    };
    return SectionCard(
      title: 'Health',
      trailing: keyStateChip(controller.keyState),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          CheckRow(
            kind: kind,
            title: switch (controller.keyState) {
              VaultKeyState.unavailable => 'Cannot verify the complete key',
              VaultKeyState.legacyRsa =>
                'Reveal an item to recover the public key',
              VaultKeyState.replaced => 'The registered key has changed',
              VaultKeyState.invalidated =>
                'The platform reports an invalid key',
              _ => health.summary,
            },
            detail: 'probeKey → getKeyInfo(keyAlias: "vault", '
                'checkValidity: true)',
          ),
          CheckRow(
            kind:
                status.existsAndValid ? StatusKind.success : StatusKind.danger,
            title: 'biometricKeyExists(checkValidity: true) → '
                '${status.existsAndValid}',
          ),
          if (controller.keyState == VaultKeyState.healthy)
            const CheckRow(
              kind: StatusKind.success,
              title: 'Matches the key registered with the server',
            ),
          if (controller.keyState == VaultKeyState.invalidated) ...[
            const SizedBox(height: 8),
            const CapabilityBanner(
              kind: StatusKind.danger,
              title: 'Check the key before replacing it',
              message: 'A damaged pair or a biometric enrollment change '
                  'can invalidate a key. Replacing it permanently loses '
                  'access to device-only items.',
            ),
          ],
        ],
      ),
    );
  }

  Widget _infoCard(KeyInfo info) {
    String fingerprintOf(String? key) {
      if (key == null) return '';
      try {
        return shortFingerprint(ParsedPublicKey.parse(key).fingerprint);
      } on FormatException {
        return 'unparseable';
      }
    }

    String show(Object? v) => v == null ? '' : '$v';
    return SectionCard(
      title: 'getKeyInfo',
      subtitle: 'What the plugin reports for alias "vault"',
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          KeyValueRow(
              label: 'exists', value: show(info.exists), copyable: false),
          KeyValueRow(
              label: 'isValid', value: show(info.isValid), copyable: false),
          KeyValueRow(
              label: 'keyType',
              value: show(info.keyType?.name),
              copyable: false),
          KeyValueRow(
              label: 'decryptionAlgorithm',
              value: show(info.decryptionAlgorithm?.name),
              copyable: false),
          KeyValueRow(
              label: 'isHybridMode',
              value: show(info.isHybridMode),
              copyable: false),
          KeyValueRow(
              label: 'Signing key security level',
              value: info.securityLevel?.name ?? 'Unknown',
              copyable: false),
          KeyValueRow(
              label: 'Device PIN / passcode',
              value: switch (info.allowsDeviceCredentials) {
                true => 'Accepted',
                false => 'Biometrics only',
                null => 'Unknown',
              },
              copyable: false),
          KeyValueRow(
              label: 'Enrollment change invalidates key',
              value: switch (info.invalidatedByBiometricEnrollment) {
                true => 'Yes',
                false => 'No',
                null => 'Unknown',
              },
              copyable: false),
          KeyValueRow(
            label: 'publicKey fingerprint',
            value: fingerprintOf(info.publicKey),
            monospace: true,
            copyable: false,
          ),
          if (info.decryptingPublicKey != null) ...[
            KeyValueRow(
              label: 'decryptingPublicKey fingerprint',
              value: fingerprintOf(info.decryptingPublicKey),
              monospace: true,
              copyable: false,
            ),
          ],
          if (info.isHybridMode == true)
            Caption(info.decryptionAlgorithm == DecryptionAlgorithm.xWing
                ? 'The signing key confirms the software X-Wing key during '
                    'registration. Its security level and any attestation '
                    'apply only to signing. X-Wing uses the seed in app memory.'
                : 'The separate software EC decryption key is wrapped by '
                    'an Android Keystore AES key. The reported security '
                    'level applies only to the signing key.'),
        ],
      ),
    );
  }

  Widget _registrationCard(VaultController controller) {
    final record = controller.record;
    if (record == null) {
      return const CapabilityBanner(
        title: 'Not registered',
        message: 'This device has no registered vault key.',
      );
    }
    return SectionCard(
      title: 'Registered with the server',
      subtitle: 'Generation ${record.generation} · '
          '${formatTimestamp(record.registeredAt)}',
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          KeyValueRow(
              label: 'Scheme', value: record.scheme.label, copyable: false),
          Caption(record.scheme.description),
          KeyValueRow(
            label: 'Sealing key',
            value: shortFingerprint(record.encryptionKeyFingerprint),
            monospace: true,
            copyable: false,
          ),
          KeyValueRow(label: 'Device id', value: record.deviceId),
        ],
      ),
    );
  }
}

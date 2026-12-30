import 'dart:convert';

import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/ui.dart';
import 'package:flutter/material.dart';

import '../state/compliance_controller.dart';
import '../state/explorer_state.dart';
import 'form_widgets.dart';

const JsonEncoder _prettyJson = JsonEncoder.withIndent('  ');

/// Interactive Regional Compliance & GDPR section rendered on [DeviceScreen].
class ComplianceSection extends StatelessWidget {
  /// Creates the section.
  const ComplianceSection({super.key});

  @override
  Widget build(BuildContext context) {
    final c = ExplorerScope.of(context).compliance;
    return ListenableBuilder(
      listenable: c,
      builder: (context, _) {
        final theme = Theme.of(context);
        final policy = c.policy;
        final consent = c.activeConsent;
        final frameworks = policy.frameworks.toList()
          ..sort((a, b) => a.name.compareTo(b.name));
        final exporting = c.isBusy(ComplianceController.inventoryOp);
        final erasing = c.isBusy(ComplianceController.eraseAllOp);
        final isRestricted = c.region != ComplianceRegion.unrestricted;

        return SectionCard(
          title: 'Regional Compliance & GDPR',
          subtitle:
              'Live BiometricSignature.initialize() policy & Art. 7 / 15 / 17 controls',
          trailing: StatusChip(
            key: const ValueKey('compliance.statusChip'),
            label: isRestricted ? c.region.code : 'Unrestricted',
            kind: isRestricted ? StatusKind.success : StatusKind.neutral,
            icon: isRestricted
                ? Icons.verified_user_outlined
                : Icons.public_outlined,
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              UnexpectedErrorBanner(controller: c),
              if (c.unexpectedError != null) const SizedBox(height: 12),
              Text('Region preset', style: theme.textTheme.titleSmall),
              const SizedBox(height: 6),
              InputDecorator(
                decoration: const InputDecoration(
                  isDense: true,
                  border: OutlineInputBorder(),
                ),
                child: DropdownButtonHideUnderline(
                  child: DropdownButton<ComplianceRegion>(
                    key: const ValueKey('compliance.region'),
                    value: c.region,
                    isDense: true,
                    isExpanded: true,
                    items: [
                      for (final r in ComplianceRegion.values)
                        DropdownMenuItem<ComplianceRegion>(
                          value: r,
                          child: Text(
                            complianceRegionLabel(r),
                            overflow: TextOverflow.ellipsis,
                          ),
                        ),
                    ],
                    onChanged: (next) {
                      if (next != null) c.selectRegion(next);
                    },
                  ),
                ),
              ),
              const SizedBox(height: 12),
              Text('Composable framework overlays',
                  style: theme.textTheme.titleSmall),
              const SizedBox(height: 6),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  for (final overlay in complianceOverlayOptions)
                    FilterChip(
                      key: ValueKey('compliance.overlay.${overlay.name}'),
                      label: Text(complianceFrameworkLabel(overlay)),
                      selected: c.selectedOverlays.contains(overlay),
                      onSelected: (selected) =>
                          c.toggleOverlay(overlay, selected),
                    ),
                ],
              ),
              const SizedBox(height: 12),
              Text('Active legal frameworks',
                  style: theme.textTheme.titleSmall),
              const SizedBox(height: 6),
              if (frameworks.isEmpty)
                Text(
                  'None (legacy unrestricted behavior)',
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                  ),
                )
              else
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: [
                    for (final f in frameworks)
                      StatusChip(
                        label: complianceFrameworkLabel(f),
                        kind: StatusKind.info,
                        showIcon: false,
                      ),
                  ],
                ),
              const Divider(height: 24),
              _ConsentSubsection(controller: c, consent: consent),
              const Divider(height: 24),
              _PolicyRulesSubsection(policy: policy),
              const Divider(height: 24),
              _InventorySubsection(
                controller: c,
                exporting: exporting,
              ),
              const Divider(height: 24),
              _ErasureSubsection(
                controller: c,
                erasing: erasing,
              ),
            ],
          ),
        );
      },
    );
  }
}

class _ConsentSubsection extends StatelessWidget {
  const _ConsentSubsection({required this.controller, required this.consent});

  final ComplianceController controller;
  final BiometricConsentRecord? consent;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final requiredByPolicy = controller.policy.requireExplicitConsent;
    final statusChip = consent != null
        ? const StatusChip(
            key: ValueKey('compliance.consent.status'),
            label: 'Consent granted',
            kind: StatusKind.success,
          )
        : StatusChip(
            key: const ValueKey('compliance.consent.status'),
            label: requiredByPolicy ? 'Consent required' : 'Not granted',
            kind: requiredByPolicy ? StatusKind.warning : StatusKind.neutral,
          );

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Wrap(
          spacing: 8,
          runSpacing: 6,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('GDPR Art. 7 Explicit Consent',
                style: theme.textTheme.titleSmall),
            statusChip,
          ],
        ),
        const SizedBox(height: 6),
        if (consent != null) ...[
          KeyValueRow(
            label: 'consentVersion',
            value: consent!.consentVersion,
            copyable: false,
          ),
          KeyValueRow(
            label: 'purpose',
            value: consent!.purpose,
            copyable: false,
          ),
          KeyValueRow(
            label: 'grantedAt',
            value: consent!.grantedAt.toUtc().toIso8601String(),
            copyable: false,
          ),
        ] else
          Text(
            requiredByPolicy
                ? 'Active policy blocks biometric operations until explicit '
                    'consent is recorded.'
                : 'Consent is optional under the active policy, or can be '
                    'recorded for this region.',
            style: theme.textTheme.bodySmall?.copyWith(
              color: theme.colorScheme.onSurfaceVariant,
            ),
          ),
        const SizedBox(height: 8),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            FilledButton.tonalIcon(
              key: const ValueKey('compliance.consent.grant'),
              onPressed: controller.grantConsent,
              icon: const Icon(Icons.check_circle_outline),
              label: const Text('Grant consent'),
            ),
            OutlinedButton.icon(
              key: const ValueKey('compliance.consent.revoke'),
              onPressed: consent == null ? null : controller.revokeConsent,
              icon: const Icon(Icons.cancel_outlined),
              label: const Text('Withdraw consent'),
            ),
          ],
        ),
      ],
    );
  }
}

class _PolicyRulesSubsection extends StatelessWidget {
  const _PolicyRulesSubsection({required this.policy});

  final CompliancePolicy policy;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final rules = <(String, bool)>[
      ('Auth required', policy.requireAuthentication),
      ('Hardware backed', policy.requireHardwareBacked),
      ('Unlocked device', policy.requireUnlockedDevice),
      ('Enrollment binding', policy.requireBiometricEnrollmentBinding),
      ('No credential fallback', policy.forbidDeviceCredentialsFallback),
      ('No legacy PKCS#1', policy.forbidLegacyRsaPkcs1),
      ('PII metadata checks', policy.forbidPiiInMetadata),
      ('Explicit consent', policy.requireExplicitConsent),
    ];
    final retention = policy.maxKeyRetentionAdvisory;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text('Requested policy rules', style: theme.textTheme.titleSmall),
        const Text(
            'Check the inventory for actual key properties. Windows Hello cannot confirm enrollment binding.'),
        const SizedBox(height: 6),
        for (final (label, enforced) in rules)
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 2),
            child: Row(
              children: [
                Expanded(
                  child: Text(label, style: theme.textTheme.bodySmall),
                ),
                const SizedBox(width: 8),
                StatusChip(
                  label: enforced ? 'Required' : 'Off',
                  kind: enforced ? StatusKind.success : StatusKind.neutral,
                  showIcon: false,
                ),
              ],
            ),
          ),
        Padding(
          padding: const EdgeInsets.symmetric(vertical: 2),
          child: Row(
            children: [
              Expanded(
                child: Text(
                  'Retention advisory',
                  style: theme.textTheme.bodySmall,
                ),
              ),
              const SizedBox(width: 8),
              StatusChip(
                label: retention == null ? 'None' : '${retention.inDays} days',
                kind: retention == null ? StatusKind.neutral : StatusKind.info,
                showIcon: false,
              ),
            ],
          ),
        ),
      ],
    );
  }
}

class _InventorySubsection extends StatelessWidget {
  const _InventorySubsection({
    required this.controller,
    required this.exporting,
  });

  final ComplianceController controller;
  final bool exporting;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final inventory = controller.lastInventory;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text('GDPR Art. 15 Key Inventory', style: theme.textTheme.titleSmall),
        const SizedBox(height: 4),
        Text(
          'Exports non-secret metadata only (no raw aliases, keys, or '
          'biometric templates).',
          style: theme.textTheme.bodySmall?.copyWith(
            color: theme.colorScheme.onSurfaceVariant,
          ),
        ),
        const SizedBox(height: 8),
        Align(
          alignment: Alignment.centerLeft,
          child: RunButton(
            key: const ValueKey('compliance.inventory.export'),
            label: 'Export Key Inventory',
            icon: Icons.fact_check_outlined,
            tonal: true,
            busy: exporting,
            onPressed: controller.exportKeyInventory,
          ),
        ),
        if (inventory != null) ...[
          const SizedBox(height: 8),
          KeyValueRow(
            label: 'biometricDataStoredByPlugin',
            value: '${inventory.biometricDataStoredByPlugin}',
            copyable: false,
          ),
          KeyValueRow(
            label: 'keyCount',
            value: '${inventory.keys.length}',
            copyable: false,
          ),
          const SizedBox(height: 6),
          MonoBlock(
            key: const ValueKey('compliance.inventory.json'),
            label: 'Key inventory JSON',
            text: _prettyJson.convert(inventory.toJson()),
            maxHeight: 220,
          ),
        ],
      ],
    );
  }
}

class _ErasureSubsection extends StatelessWidget {
  const _ErasureSubsection({
    required this.controller,
    required this.erasing,
  });

  final ComplianceController controller;
  final bool erasing;

  Future<void> _confirmAndErase(BuildContext context) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Erase all user data?'),
        content: const Text(
          'Deletes all biometric keys managed by this plugin, verifies removal '
          'against the key inventory, and revokes all in-memory consent records.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(context).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            key: const ValueKey('compliance.erasure.confirm'),
            style: FilledButton.styleFrom(
              backgroundColor: Theme.of(context).colorScheme.error,
              foregroundColor: Theme.of(context).colorScheme.onError,
            ),
            onPressed: () => Navigator.of(context).pop(true),
            child: const Text('Erase all data'),
          ),
        ],
      ),
    );
    if (confirmed == true) {
      await controller.eraseAllUserData();
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final receipt = controller.lastErasureReceipt;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text('GDPR Art. 17 Right to Erasure',
            style: theme.textTheme.titleSmall),
        const SizedBox(height: 4),
        Text(
          'Calls eraseAllUserData() to delete all plugin keys, verify removal, '
          'and revoke in-memory consent.',
          style: theme.textTheme.bodySmall?.copyWith(
            color: theme.colorScheme.onSurfaceVariant,
          ),
        ),
        const SizedBox(height: 8),
        Align(
          alignment: Alignment.centerLeft,
          child: FilledButton.icon(
            key: const ValueKey('compliance.erasure.eraseAll'),
            style: FilledButton.styleFrom(
              backgroundColor: theme.colorScheme.error,
              foregroundColor: theme.colorScheme.onError,
            ),
            onPressed: erasing ? null : () => _confirmAndErase(context),
            icon: erasing
                ? SizedBox.square(
                    dimension: 18,
                    child: CircularProgressIndicator(
                      strokeWidth: 2,
                      color: theme.colorScheme.onError,
                    ),
                  )
                : const Icon(Icons.delete_forever_outlined),
            label: Text(erasing ? 'Erasing…' : 'Erase All User Data'),
          ),
        ),
        if (receipt != null) ...[
          const SizedBox(height: 8),
          Wrap(
            spacing: 8,
            runSpacing: 6,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              StatusChip(
                key: const ValueKey('compliance.erasure.status'),
                label: receipt.verifiedRemoved
                    ? 'Verified removed'
                    : 'Verification incomplete',
                kind: receipt.verifiedRemoved
                    ? StatusKind.success
                    : StatusKind.danger,
              ),
              Text(
                '${receipt.priorKeyCount} → ${receipt.remainingKeyCount} keys',
                style: theme.textTheme.bodySmall,
              ),
            ],
          ),
          const SizedBox(height: 6),
          KeyValueRow(
            label: 'scope',
            value: receipt.scope,
            copyable: false,
          ),
          KeyValueRow(
            label: 'deleteSucceeded',
            value: '${receipt.deleteSucceeded}',
            copyable: false,
          ),
          KeyValueRow(
            label: 'verifiedRemoved',
            value: '${receipt.verifiedRemoved}',
            copyable: false,
          ),
          KeyValueRow(
            label: 'consentRevoked',
            value: '${receipt.consentRevoked}',
            copyable: false,
          ),
          const SizedBox(height: 6),
          MonoBlock(
            key: const ValueKey('compliance.erasure.receipt'),
            label: 'DataErasureReceipt JSON',
            text: _prettyJson.convert(receipt.toJson()),
            maxHeight: 220,
          ),
        ],
      ],
    );
  }
}

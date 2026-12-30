import 'dart:convert';

import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/ui.dart';
import 'package:flutter/material.dart';

import '../state/compliance_controller.dart';

const JsonEncoder _prettyJson = JsonEncoder.withIndent('  ');

/// Zero-PII live audit feed tab for [DevConsoleScaffold].
class ComplianceAuditView extends StatelessWidget {
  /// Creates the view.
  const ComplianceAuditView({super.key, required this.controller});

  /// Compliance controller supplying the audit ring buffer.
  final ComplianceController controller;

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: controller,
      builder: (context, _) {
        final events = controller.auditEvents.reversed.toList();
        return Column(
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 8, 8, 0),
              child: Row(
                children: [
                  Expanded(
                    child: Text(
                      '${events.length} event${events.length == 1 ? '' : 's'}'
                      ' · newest first · zero-PII',
                      overflow: TextOverflow.ellipsis,
                      style: Theme.of(context).textTheme.labelLarge,
                    ),
                  ),
                  TextButton.icon(
                    onPressed:
                        events.isEmpty ? null : controller.clearAuditEvents,
                    icon: const Icon(Icons.delete_sweep_outlined),
                    label: const Text('Clear'),
                  ),
                ],
              ),
            ),
            Expanded(
              child: events.isEmpty
                  ? const Center(
                      child: Padding(
                        padding: EdgeInsets.all(24),
                        child: Text(
                          'No compliance audit events yet. Events never '
                          'contain raw aliases, payloads, signatures, or keys.',
                          textAlign: TextAlign.center,
                        ),
                      ),
                    )
                  : ListView.builder(
                      itemCount: events.length,
                      itemBuilder: (context, i) =>
                          _AuditEventTile(event: events[i]),
                    ),
            ),
          ],
        );
      },
    );
  }
}

class _AuditEventTile extends StatelessWidget {
  const _AuditEventTile({required this.event});

  final ComplianceAuditEvent event;

  StatusKind get _kind => switch (event.outcome) {
        ComplianceAuditOutcome.succeeded => StatusKind.success,
        ComplianceAuditOutcome.consentRequired => StatusKind.warning,
        ComplianceAuditOutcome.policyBlocked ||
        ComplianceAuditOutcome.failed =>
          StatusKind.danger,
      };

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final t = event.timestampUtc.toUtc();
    String two(int v) => v.toString().padLeft(2, '0');
    final time = '${two(t.hour)}:${two(t.minute)}:${two(t.second)}Z';
    final sortedFrameworks = event.frameworks.map((f) => f.name).toList()
      ..sort();

    return ExpansionTile(
      leading: Icon(
        statusIconFor(_kind),
        color: context.statusColors.accent(_kind, theme.colorScheme),
      ),
      title: Text(
        event.operation.name,
        style: monospaceStyle(context, base: theme.textTheme.titleSmall),
      ),
      subtitle: Text(
        '$time · ${event.outcome.name} · ${event.region.code}',
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
      ),
      childrenPadding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
      expandedCrossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        KeyValueRow(
          label: 'timestampUtc',
          value: t.toIso8601String(),
          copyable: false,
        ),
        KeyValueRow(
          label: 'operation',
          value: event.operation.name,
          copyable: false,
        ),
        KeyValueRow(
          label: 'outcome',
          value: event.outcome.name,
          copyable: false,
        ),
        KeyValueRow(
          label: 'region',
          value: event.region.code,
          copyable: false,
        ),
        KeyValueRow(
          label: 'frameworks',
          value:
              sortedFrameworks.isEmpty ? 'none' : sortedFrameworks.join(', '),
          copyable: false,
        ),
        if (event.aliasScope != null)
          KeyValueRow(
            label: 'aliasScope',
            value: event.aliasScope!,
            copyable: false,
          ),
        if (event.policyRule != null)
          KeyValueRow(
            label: 'policyRule',
            value: event.policyRule!,
            copyable: false,
          ),
        if (event.errorCode != null)
          KeyValueRow(
            label: 'errorCode',
            value: event.errorCode!.name,
            copyable: false,
          ),
        if (event.securityLevel != null)
          KeyValueRow(
            label: 'securityLevel',
            value: event.securityLevel!.name,
            copyable: false,
          ),
        const SizedBox(height: 8),
        Align(
          alignment: Alignment.centerLeft,
          child: OutlinedButton.icon(
            onPressed: () => copyToClipboard(
              context,
              _prettyJson.convert(event.toJson()),
              what: 'Audit event JSON',
            ),
            icon: const Icon(Icons.copy),
            label: const Text('Copy JSON'),
          ),
        ),
      ],
    );
  }
}

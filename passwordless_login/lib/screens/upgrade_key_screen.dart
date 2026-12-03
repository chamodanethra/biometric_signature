import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/ui.dart';
import 'package:flutter/material.dart';

import '../app_scope.dart';
import '../client/accounts.dart';
import '../client/auth_client.dart';
import '../client/outcome.dart';
import '../client/signature_types.dart';
import '../widgets/app_scaffold.dart';
import '../widgets/outcome_view.dart';
import 'attestation_report_screen.dart';
import 'preflight_screen.dart';
import 'recovery_screen.dart';

/// Replaces an account's key with one of another signature type ("upgrade
/// key algorithm"). No recovery code is needed: the current key authorises
/// the new one.
class UpgradeKeyScreen extends StatefulWidget {
  /// Creates the screen.
  const UpgradeKeyScreen({super.key, required this.account});

  /// The account whose key is replaced.
  final LocalAccount account;

  @override
  State<UpgradeKeyScreen> createState() => _UpgradeKeyScreenState();
}

class _UpgradeKeyScreenState extends State<UpgradeKeyScreen> {
  AuthOutcome<List<SignatureType>>? _targets;
  SignatureType? _chosen;
  bool _busy = false;
  String? _step;
  AuthOutcome<Registration>? _outcome;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => _loadTargets());
  }

  Future<void> _loadTargets() async {
    final targets =
        await AppScope.of(context).client.upgradeTargets(widget.account);
    if (mounted) setState(() => _targets = targets);
  }

  Future<void> _upgrade(SignatureType type) {
    _chosen = type;
    return _run(() => AppScope.of(context).client.upgradeKey(
          account: widget.account,
          signatureType: type,
          onProgress: _progress,
        ));
  }

  Future<void> _retryUpload() => _run(
      () => AppScope.of(context).client.retryUpload(onProgress: _progress));

  void _progress(String step) {
    if (mounted) setState(() => _step = step);
  }

  Future<void> _run(
      Future<AuthOutcome<Registration>> Function() operation) async {
    setState(() {
      _busy = true;
      _outcome = null;
      _step = null;
    });
    final outcome = await operation();
    if (!mounted) return;
    setState(() {
      _busy = false;
      _outcome = outcome;
    });
    if (outcome case Success(:final value)) {
      await Navigator.of(context).pushReplacement(MaterialPageRoute<void>(
        builder: (_) =>
            AttestationReportScreen(report: value.report, registration: value),
      ));
    }
  }

  void _open(Widget screen, {bool replace = false}) {
    final route = MaterialPageRoute<void>(builder: (_) => screen);
    final navigator = Navigator.of(context);
    replace ? navigator.pushReplacement(route) : navigator.push(route);
  }

  @override
  Widget build(BuildContext context) {
    final account = widget.account;
    final targets = _targets;
    final outcome = _outcome;
    final chosen = _chosen;
    return AppScaffold(
      title: 'Upgrade key algorithm',
      body: PageList(children: [
        SectionCard(
          title: 'New key type',
          subtitle: 'isSignatureTypeSupported() and the server’s algorithm '
              'policy',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Explainer(
                'Replaces the key for ${account.username} without the '
                'recovery code. A new key is created under a fresh alias '
                '(${account.alias} stays usable until the end); the current '
                'key signs a one-time request that names the new key, the '
                'new key signs the same bytes, and only then does the '
                'server retire the current key. Expect three prompts. '
                'Listed are the types this device can create, the server '
                'accepts, and that are not weaker than the current key.',
              ),
              const SizedBox(height: 4),
              switch (targets) {
                null => const LinearProgressIndicator(),
                Success(value: final types) when types.isEmpty =>
                  const Explainer('This device can create no key type that '
                      'the server accepts in place of the current one.'),
                Success(value: final types) => Column(children: [
                    for (final type in types)
                      ListTile(
                        key: Key('upgrade-to-${type.name}'),
                        contentPadding: EdgeInsets.zero,
                        enabled: !_busy,
                        leading: const Icon(Icons.key),
                        title: Text(type.label),
                        subtitle: Text('signatureType: ${type.name} · signs '
                            'with ${type.algorithm.label}'),
                        trailing: const Icon(Icons.chevron_right),
                        onTap: () => _upgrade(type),
                      ),
                  ]),
                _ => OutcomeView(
                    outcome: targets,
                    onRetry: _loadTargets,
                    onRebind: () =>
                        _open(RecoveryScreen(account: account), replace: true),
                  ),
              },
            ],
          ),
        ),
        ...platformBanners(context,
            onOpenConsole: () => openServerConsole(context)),
        if (_busy)
          Row(children: [
            const SizedBox.square(
              dimension: 20,
              child: CircularProgressIndicator(strokeWidth: 2),
            ),
            const SizedBox(width: 12),
            Expanded(child: Text(_step ?? 'Working…')),
          ]),
        if (outcome != null)
          OutcomeView(
            outcome: outcome,
            onRetry: switch (outcome) {
              Retryable(retry: RetryKind.checkUpgrade) => _retryUpload,
              _ => chosen == null ? null : () => _upgrade(chosen),
            },
            onPreflight: () => _open(const PreflightScreen()),
            onRebind: () =>
                _open(RecoveryScreen(account: account), replace: true),
            onViewReport: switch (outcome) {
              Rejected(:final report?) => () => _open(
                  AttestationReportScreen(report: report, rejected: true)),
              _ => null,
            },
          ),
      ]),
    );
  }
}

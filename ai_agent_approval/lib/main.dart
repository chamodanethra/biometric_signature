import 'dart:convert';
import 'package:biometric_signature/biometric_signature.dart';
import 'package:flutter/material.dart';
import 'policy.dart';

void main() => runApp(MaterialApp(
    theme: ThemeData(colorSchemeSeed: Colors.teal, useMaterial3: true),
    home: const ApprovalDemo()));

class ApprovalDemo extends StatefulWidget {
  const ApprovalDemo({super.key});
  @override
  State<ApprovalDemo> createState() => _ApprovalDemoState();
}

class _ApprovalDemoState extends State<ApprovalDemo> {
  static const alias = 'agent.demo.owner.v1';
  final api = BiometricSignature();
  final policy = Policy();
  bool busy = false;

  Future<void> run(Future<void> Function() operation) async {
    setState(() => busy = true);
    try {
      await operation();
    } catch (_) {
      policy.reject();
      policy.record(
          'Unable to complete request. Check biometric enrollment and key availability.');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> enroll() async {
    final info = await api.getKeyInfo(keyAlias: alias);
    if (info.exists == true) {
      if (info.keyType != KeyType.ecdsaP256 ||
          info.requiresAuthentication != true ||
          info.allowsDeviceCredentials == true) {
        policy.record('Existing key does not meet demo policy');
        return;
      }
      policy.enroll(info.publicKey!);
      return;
    }
    final result = await api.createKeys(
        keyAlias: alias,
        promptMessage: 'Set up demo approvals',
        config: CreateKeysConfig(
            keyTypes: [KeyType.ecdsaP256],
            failIfExists: true,
            enforceBiometric: true,
            requireAuthentication: true,
            useDeviceCredentials: false));
    if (result.code != BiometricError.success) {
      policy.record('Enrollment failed · ${result.code?.name}');
      return;
    }
    policy.enroll(result.publicKey!);
  }

  Future<void> approve(Request request) async {
    final result = await api.createSignatureFromBytes(
        keyAlias: alias,
        payload: request.bytes,
        promptMessage: 'Simulate deploying demo-app-1.0.0 to production',
        config: CreateSignatureConfig(allowDeviceCredentials: false));
    if (result.code != BiometricError.success || result.signature == null) {
      policy.reject();
      return;
    }
    policy.submit(request.nonce, base64Decode(result.signature!));
  }

  @override
  Widget build(BuildContext context) {
    final request = policy.pending;
    final style = Theme.of(context).textTheme;
    return Scaffold(
        appBar: AppBar(title: const Text('Agent approvals')),
        body: SafeArea(
            child: ListView(padding: const EdgeInsets.all(20), children: [
          Text('Local simulation', style: style.headlineSmall),
          const Text(
              'No network calls or real deployments. The approval key stays on this device.'),
          const SizedBox(height: 16),
          if (busy) const LinearProgressIndicator(),
          if (!policy.enrolled)
            FilledButton(
                onPressed: busy ? null : () => run(enroll),
                child: const Text('Enroll demo owner')),
          if (request == null)
            for (final item in const {
              Proposal.readDocs: 'Read public docs',
              Proposal.deploy: 'Request deployment',
              Proposal.exportRecords: 'Export customer records'
            }.entries)
              OutlinedButton(
                  onPressed: busy
                      ? null
                      : () => setState(() => policy.propose(item.key)),
                  child: Text(item.value))
          else ...[
            Text('High risk · Review deployment', style: style.titleLarge),
            SelectableText(
                const JsonEncoder.withIndent('  ')
                    .convert(jsonDecode(request.details)),
                style: const TextStyle(fontFamily: 'monospace')),
            FilledButton.icon(
                onPressed: busy ? null : () => run(() => approve(request)),
                icon: const Icon(Icons.fingerprint),
                label: const Text('Approve simulation')),
            TextButton(
                onPressed: busy ? null : () => setState(policy.reject),
                child: const Text('Deny')),
          ],
          const Divider(),
          Text('Session audit', style: style.titleLarge),
          for (final event in policy.audit)
            ListTile(contentPadding: EdgeInsets.zero, title: Text(event)),
        ])));
  }
}

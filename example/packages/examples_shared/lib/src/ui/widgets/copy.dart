import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

/// Copies [text] to the clipboard and shows a short confirmation.
///
/// **Demo helper — not PCI-redacted:** puts [text] on the OS clipboard verbatim
/// with no expiry or masking. Do not expose for PAN/SAD, decrypted secrets, or
/// private key material in production apps.
Future<void> copyToClipboard(BuildContext context, String text,
    {String? what}) async {
  await Clipboard.setData(ClipboardData(text: text));
  if (!context.mounted) return;
  ScaffoldMessenger.maybeOf(context)
    ?..hideCurrentSnackBar()
    ..showSnackBar(SnackBar(
      content: Text('${what ?? 'Value'} copied'),
      duration: const Duration(seconds: 2),
    ));
}

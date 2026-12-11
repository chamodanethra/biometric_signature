import 'package:flutter/material.dart';

import 'app.dart';
import 'services.dart';

/// Secure Vault demonstrates public key encryption and authenticated
/// decryption. See README.md for the walkthrough.
void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(SecureVaultApp(services: AppServices.device()));
}

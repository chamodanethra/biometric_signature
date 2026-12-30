import 'package:biometric_signature/biometric_signature.dart';
import 'package:flutter/material.dart';

import 'app.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  const regionCode = String.fromEnvironment(
    'COMPLIANCE_REGION',
    defaultValue: 'EU',
  );
  BiometricSignature.initialize(
    ComplianceConfig.forRegionCode(regionCode),
  );
  runApp(const ExplorerApp());
}

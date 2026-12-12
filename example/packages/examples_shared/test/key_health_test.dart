import 'package:biometric_signature/biometric_signature.dart';
import 'package:examples_shared/ui.dart';
import 'package:flutter/services.dart' show PlatformException;
import 'package:flutter_test/flutter_test.dart';

class _RetryableKeyStore extends BiometricSignature {
  int reads = 0;

  @override
  Future<KeyInfo> getKeyInfo({
    String? keyAlias,
    bool checkValidity = false,
    KeyFormat keyFormat = KeyFormat.base64,
  }) async {
    expect(keyAlias, 'vault');
    expect(checkValidity, isTrue);
    if (++reads == 1) throw PlatformException(code: 'notAvailable');
    return KeyInfo(exists: true, isValid: true);
  }
}

void main() {
  test('a failed probe preserves the alias and leaves key existence unknown',
      () async {
    final api = _RetryableKeyStore();
    final first = await probeKey(api, alias: 'vault');
    expect(first.status, KeyHealthStatus.unavailable);
    expect(first.alias, 'vault');
    expect(first.info.exists, isNull);
    expect(first.info.isValid, isNull);
    expect(first.isHealthy, isFalse);
    expect(first.summary, contains('Try again'));

    final retry = await probeKey(api, alias: 'vault');
    expect(retry.status, KeyHealthStatus.healthy);
    expect(retry.info.exists, isTrue);
    expect(api.reads, 2);
  });
}

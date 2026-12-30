import '../../biometric_signature_platform_interface.dart' show KeyType;
import 'compliance_region.dart';

/// Immutable set of enforcement flags and advisory limits governing biometric
/// key creation, cryptographic usage, metadata hygiene, and consent.
///
/// Multiple policies combine with [merge] using strictest-wins semantics:
/// booleans combine with logical OR, [frameworks] with set union, and
/// [maxKeyRetentionAdvisory] keeps the shortest non-null duration.
class CompliancePolicy {
  /// Preferred key type ordering applied when [preferHardwareKeyTypes] is
  /// enabled and `CreateKeysConfig.keyTypes` is omitted (`null`).
  static const List<KeyType> preferredKeyTypeOrder = <KeyType>[
    KeyType.mlDsa65,
    KeyType.ecdsaP256,
    KeyType.rsa3072,
    KeyType.rsa2048,
  ];

  /// Default unrestricted policy preserving 100% legacy plugin behavior.
  static const CompliancePolicy unrestricted = CompliancePolicy();

  /// Creates an immutable [CompliancePolicy].
  const CompliancePolicy({
    this.requireAuthentication = false,
    this.requireHardwareBacked = false,
    this.requireUnlockedDevice = false,
    this.requireBiometricEnrollmentBinding = false,
    this.forbidDeviceCredentialsFallback = false,
    this.forbidLegacyRsaPkcs1 = false,
    this.forbidImmutableStringDecrypt = false,
    this.forbidPiiInMetadata = false,
    this.requireExplicitConsent = false,
    this.preferHardwareKeyTypes = false,
    this.maxKeyRetentionAdvisory,
    Set<ComplianceFramework> frameworks = const <ComplianceFramework>{},
  }) : _frameworks = frameworks;

  /// Requires user authentication (`CreateKeysConfig.requireAuthentication`).
  final bool requireAuthentication;

  /// Requires hardware-backed key storage (`CreateKeysConfig.requireHardwareBacked`).
  final bool requireHardwareBacked;

  /// Requires the device to be unlocked (`CreateKeysConfig.unlockedDeviceRequired`).
  final bool requireUnlockedDevice;

  /// Requires keys to be invalidated on biometric enrollment changes
  /// (`CreateKeysConfig.setInvalidatedByBiometricEnrollment`).
  final bool requireBiometricEnrollmentBinding;

  /// Forbids falling back to device credentials (PIN/pattern/password/passcode).
  final bool forbidDeviceCredentialsFallback;

  /// Forbids legacy RSAES-PKCS1-v1_5 decryption fallback.
  final bool forbidLegacyRsaPkcs1;

  /// Forbids `decrypt()` returning an immutable Dart `String`; callers must
  /// use `decryptBytes()` or `withDecryptedBytes()`.
  final bool forbidImmutableStringDecrypt;

  /// Rejects email addresses and Luhn-valid 13–19 digit PAN-like sequences in
  /// key aliases and user-facing prompt strings.
  final bool forbidPiiInMetadata;

  /// Requires an active, valid [BiometricConsentRecord] (or positive
  /// `ConsentVerifier` response) before biometric operations run.
  final bool requireExplicitConsent;

  /// Supplies [preferredKeyTypeOrder] when `CreateKeysConfig.keyTypes` is null.
  final bool preferHardwareKeyTypes;

  /// Advisory maximum key retention period (e.g. 3 years / 1095 days for BIPA).
  final Duration? maxKeyRetentionAdvisory;

  final Set<ComplianceFramework> _frameworks;

  /// Unmodifiable set of compliance frameworks represented by this policy.
  Set<ComplianceFramework> get frameworks =>
      Set<ComplianceFramework>.unmodifiable(
        _frameworks,
      );

  /// Returns the baseline privacy preset for [region].
  factory CompliancePolicy.forRegion(ComplianceRegion region) {
    switch (region) {
      case ComplianceRegion.unrestricted:
        return unrestricted;
      case ComplianceRegion.us:
        return _privacyBaseline(
          frameworks: region.defaultFrameworks,
          maxKeyRetentionAdvisory: const Duration(days: 1095),
        );
      case ComplianceRegion.eu:
      case ComplianceRegion.uk:
      case ComplianceRegion.switzerland:
      case ComplianceRegion.canada:
      case ComplianceRegion.brazil:
      case ComplianceRegion.india:
      case ComplianceRegion.singapore:
      case ComplianceRegion.japan:
      case ComplianceRegion.southKorea:
      case ComplianceRegion.australia:
      case ComplianceRegion.china:
      case ComplianceRegion.uae:
      case ComplianceRegion.saudiArabia:
      case ComplianceRegion.southAfrica:
      case ComplianceRegion.mexico:
      case ComplianceRegion.newZealand:
      case ComplianceRegion.indonesia:
      case ComplianceRegion.malaysia:
      case ComplianceRegion.thailand:
      case ComplianceRegion.hongKong:
      case ComplianceRegion.turkey:
      case ComplianceRegion.israel:
        return _privacyBaseline(frameworks: region.defaultFrameworks);
    }
  }

  /// Returns the policy overlay for a specific [ComplianceFramework].
  factory CompliancePolicy.forFramework(ComplianceFramework framework) {
    switch (framework) {
      case ComplianceFramework.pciDss:
        return CompliancePolicy(
          requireHardwareBacked: true,
          requireUnlockedDevice: true,
          requireAuthentication: true,
          requireBiometricEnrollmentBinding: true,
          forbidLegacyRsaPkcs1: true,
          forbidPiiInMetadata: true,
          preferHardwareKeyTypes: true,
          frameworks: Set<ComplianceFramework>.unmodifiable(
            const <ComplianceFramework>{ComplianceFramework.pciDss},
          ),
        );
      case ComplianceFramework.psd2Sca:
        return CompliancePolicy(
          requireHardwareBacked: true,
          requireAuthentication: true,
          requireBiometricEnrollmentBinding: true,
          forbidDeviceCredentialsFallback: true,
          forbidLegacyRsaPkcs1: true,
          preferHardwareKeyTypes: true,
          frameworks: Set<ComplianceFramework>.unmodifiable(
            const <ComplianceFramework>{ComplianceFramework.psd2Sca},
          ),
        );
      case ComplianceFramework.nist80063Aal3:
        return CompliancePolicy(
          requireHardwareBacked: true,
          requireUnlockedDevice: true,
          requireAuthentication: true,
          requireBiometricEnrollmentBinding: true,
          forbidDeviceCredentialsFallback: true,
          forbidLegacyRsaPkcs1: true,
          preferHardwareKeyTypes: true,
          frameworks: Set<ComplianceFramework>.unmodifiable(
            const <ComplianceFramework>{ComplianceFramework.nist80063Aal3},
          ),
        );
      case ComplianceFramework.hipaa:
        return CompliancePolicy(
          requireAuthentication: true,
          requireUnlockedDevice: true,
          requireBiometricEnrollmentBinding: true,
          forbidLegacyRsaPkcs1: true,
          forbidPiiInMetadata: true,
          preferHardwareKeyTypes: true,
          frameworks: Set<ComplianceFramework>.unmodifiable(
            const <ComplianceFramework>{ComplianceFramework.hipaa},
          ),
        );
      case ComplianceFramework.samaCsf:
        return CompliancePolicy(
          requireHardwareBacked: true,
          requireUnlockedDevice: true,
          requireAuthentication: true,
          requireBiometricEnrollmentBinding: true,
          forbidDeviceCredentialsFallback: true,
          forbidLegacyRsaPkcs1: true,
          forbidPiiInMetadata: true,
          preferHardwareKeyTypes: true,
          frameworks: Set<ComplianceFramework>.unmodifiable(
            const <ComplianceFramework>{ComplianceFramework.samaCsf},
          ),
        );
      case ComplianceFramework.bipa:
        return _privacyBaseline(
          frameworks: const <ComplianceFramework>{ComplianceFramework.bipa},
          maxKeyRetentionAdvisory: const Duration(days: 1095),
        );
      case ComplianceFramework.gdpr:
      case ComplianceFramework.ukGdpr:
      case ComplianceFramework.ccpaCpra:
      case ComplianceFramework.fadp:
      case ComplianceFramework.pipeda:
      case ComplianceFramework.lgpd:
      case ComplianceFramework.dpdp:
      case ComplianceFramework.pdpa:
      case ComplianceFramework.appi:
      case ComplianceFramework.pipa:
      case ComplianceFramework.australiaPrivacyAct:
      case ComplianceFramework.pipl:
      case ComplianceFramework.uaePdpl:
      case ComplianceFramework.difcDpl:
      case ComplianceFramework.adgmDpr:
      case ComplianceFramework.saudiPdpl:
      case ComplianceFramework.popia:
      case ComplianceFramework.lfpdppp:
      case ComplianceFramework.nzPrivacyAct:
      case ComplianceFramework.indonesiaPdp:
      case ComplianceFramework.malaysiaPdpa:
      case ComplianceFramework.thailandPdpa:
      case ComplianceFramework.hkPdpo:
      case ComplianceFramework.kvkk:
      case ComplianceFramework.israelPpl:
        return _privacyBaseline(frameworks: <ComplianceFramework>{framework});
    }
  }

  static CompliancePolicy _privacyBaseline({
    required Set<ComplianceFramework> frameworks,
    Duration? maxKeyRetentionAdvisory,
  }) {
    return CompliancePolicy(
      requireAuthentication: true,
      requireHardwareBacked: false,
      requireUnlockedDevice: false,
      requireBiometricEnrollmentBinding: true,
      forbidDeviceCredentialsFallback: false,
      forbidLegacyRsaPkcs1: true,
      forbidImmutableStringDecrypt: false,
      forbidPiiInMetadata: true,
      requireExplicitConsent: true,
      preferHardwareKeyTypes: true,
      maxKeyRetentionAdvisory: maxKeyRetentionAdvisory,
      frameworks: Set<ComplianceFramework>.unmodifiable(frameworks),
    );
  }

  /// Returns a copy of this policy with selected fields replaced.
  ///
  /// Pass [clearMaxKeyRetentionAdvisory] as `true` to set
  /// [maxKeyRetentionAdvisory] back to `null`.
  CompliancePolicy copyWith({
    bool? requireAuthentication,
    bool? requireHardwareBacked,
    bool? requireUnlockedDevice,
    bool? requireBiometricEnrollmentBinding,
    bool? forbidDeviceCredentialsFallback,
    bool? forbidLegacyRsaPkcs1,
    bool? forbidImmutableStringDecrypt,
    bool? forbidPiiInMetadata,
    bool? requireExplicitConsent,
    bool? preferHardwareKeyTypes,
    Duration? maxKeyRetentionAdvisory,
    bool clearMaxKeyRetentionAdvisory = false,
    Set<ComplianceFramework>? frameworks,
  }) {
    return CompliancePolicy(
      requireAuthentication:
          requireAuthentication ?? this.requireAuthentication,
      requireHardwareBacked:
          requireHardwareBacked ?? this.requireHardwareBacked,
      requireUnlockedDevice:
          requireUnlockedDevice ?? this.requireUnlockedDevice,
      requireBiometricEnrollmentBinding: requireBiometricEnrollmentBinding ??
          this.requireBiometricEnrollmentBinding,
      forbidDeviceCredentialsFallback: forbidDeviceCredentialsFallback ??
          this.forbidDeviceCredentialsFallback,
      forbidLegacyRsaPkcs1: forbidLegacyRsaPkcs1 ?? this.forbidLegacyRsaPkcs1,
      forbidImmutableStringDecrypt:
          forbidImmutableStringDecrypt ?? this.forbidImmutableStringDecrypt,
      forbidPiiInMetadata: forbidPiiInMetadata ?? this.forbidPiiInMetadata,
      requireExplicitConsent:
          requireExplicitConsent ?? this.requireExplicitConsent,
      preferHardwareKeyTypes:
          preferHardwareKeyTypes ?? this.preferHardwareKeyTypes,
      maxKeyRetentionAdvisory: clearMaxKeyRetentionAdvisory
          ? null
          : (maxKeyRetentionAdvisory ?? this.maxKeyRetentionAdvisory),
      frameworks: Set<ComplianceFramework>.unmodifiable(
        frameworks ?? _frameworks,
      ),
    );
  }

  /// Combines this policy with [other] using strictest-wins composition:
  /// - Booleans use logical OR.
  /// - [frameworks] uses set union.
  /// - [maxKeyRetentionAdvisory] picks the shortest non-null [Duration].
  CompliancePolicy merge(CompliancePolicy other) {
    final Duration? mergedRetention;
    final a = maxKeyRetentionAdvisory;
    final b = other.maxKeyRetentionAdvisory;
    if (a == null) {
      mergedRetention = b;
    } else if (b == null) {
      mergedRetention = a;
    } else {
      mergedRetention = a <= b ? a : b;
    }

    return CompliancePolicy(
      requireAuthentication:
          requireAuthentication || other.requireAuthentication,
      requireHardwareBacked:
          requireHardwareBacked || other.requireHardwareBacked,
      requireUnlockedDevice:
          requireUnlockedDevice || other.requireUnlockedDevice,
      requireBiometricEnrollmentBinding: requireBiometricEnrollmentBinding ||
          other.requireBiometricEnrollmentBinding,
      forbidDeviceCredentialsFallback: forbidDeviceCredentialsFallback ||
          other.forbidDeviceCredentialsFallback,
      forbidLegacyRsaPkcs1: forbidLegacyRsaPkcs1 || other.forbidLegacyRsaPkcs1,
      forbidImmutableStringDecrypt:
          forbidImmutableStringDecrypt || other.forbidImmutableStringDecrypt,
      forbidPiiInMetadata: forbidPiiInMetadata || other.forbidPiiInMetadata,
      requireExplicitConsent:
          requireExplicitConsent || other.requireExplicitConsent,
      preferHardwareKeyTypes:
          preferHardwareKeyTypes || other.preferHardwareKeyTypes,
      maxKeyRetentionAdvisory: mergedRetention,
      frameworks: Set<ComplianceFramework>.unmodifiable(
        <ComplianceFramework>{..._frameworks, ...other._frameworks},
      ),
    );
  }

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) {
      return true;
    }
    if (other is! CompliancePolicy) {
      return false;
    }
    if (requireAuthentication != other.requireAuthentication ||
        requireHardwareBacked != other.requireHardwareBacked ||
        requireUnlockedDevice != other.requireUnlockedDevice ||
        requireBiometricEnrollmentBinding !=
            other.requireBiometricEnrollmentBinding ||
        forbidDeviceCredentialsFallback !=
            other.forbidDeviceCredentialsFallback ||
        forbidLegacyRsaPkcs1 != other.forbidLegacyRsaPkcs1 ||
        forbidImmutableStringDecrypt != other.forbidImmutableStringDecrypt ||
        forbidPiiInMetadata != other.forbidPiiInMetadata ||
        requireExplicitConsent != other.requireExplicitConsent ||
        preferHardwareKeyTypes != other.preferHardwareKeyTypes ||
        maxKeyRetentionAdvisory != other.maxKeyRetentionAdvisory) {
      return false;
    }
    if (_frameworks.length != other._frameworks.length) {
      return false;
    }
    return _frameworks.containsAll(other._frameworks);
  }

  @override
  int get hashCode => Object.hash(
        requireAuthentication,
        requireHardwareBacked,
        requireUnlockedDevice,
        requireBiometricEnrollmentBinding,
        forbidDeviceCredentialsFallback,
        forbidLegacyRsaPkcs1,
        forbidImmutableStringDecrypt,
        forbidPiiInMetadata,
        requireExplicitConsent,
        preferHardwareKeyTypes,
        maxKeyRetentionAdvisory,
        Object.hashAllUnordered(_frameworks),
      );
}

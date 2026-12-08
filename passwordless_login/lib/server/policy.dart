import 'package:examples_shared/attestation.dart';
import 'package:examples_shared/crypto.dart';

/// The Android applicationId of this app: what a genuine attestation names
/// in `attestationApplicationId`.
const String attestedPackageName = 'com.example.passwordless_login_example';

/// The mock server's registration and login policy. Editable in the server
/// console and persisted with the server's records.
class ServerPolicy {
  /// Creates a policy. The defaults are the strict ones.
  const ServerPolicy({
    this.requireAttestation = true,
    this.allowedSecurityLevels = const {
      SecurityLevel.trustedEnvironment,
      SecurityLevel.strongBox,
    },
    this.expectedPackage = attestedPackageName,
    this.requireLockedBootloader = false,
    this.allowedAlgorithms = const {
      SignatureAlgorithm.rsaPkcs1Sha256,
      SignatureAlgorithm.ecdsaSha256,
      SignatureAlgorithm.ecdsaSha384,
      SignatureAlgorithm.mlDsa65,
      SignatureAlgorithm.mlDsa87,
    },
    this.minimumRsaBits = 2048,
    this.registrationChallengeTtl = const Duration(minutes: 5),
    this.loginNonceTtl = const Duration(minutes: 2),
    this.sessionTtl = const Duration(minutes: 15),
  });

  /// Restores a policy from [toJson]; missing fields take their defaults.
  factory ServerPolicy.fromJson(Map<String, dynamic> json) {
    const d = ServerPolicy();
    Duration seconds(String key, Duration fallback) =>
        json[key] is int ? Duration(seconds: json[key] as int) : fallback;
    return ServerPolicy(
      requireAttestation:
          json['requireAttestation'] as bool? ?? d.requireAttestation,
      allowedSecurityLevels: json['allowedSecurityLevels'] is List
          ? {
              for (final l in json['allowedSecurityLevels'] as List)
                SecurityLevel.values.byName(l as String),
            }
          : d.allowedSecurityLevels,
      expectedPackage: json.containsKey('expectedPackage')
          ? json['expectedPackage'] as String?
          : d.expectedPackage,
      requireLockedBootloader:
          json['requireLockedBootloader'] as bool? ?? d.requireLockedBootloader,
      allowedAlgorithms: json['allowedAlgorithms'] is List
          ? {
              for (final a in json['allowedAlgorithms'] as List)
                SignatureAlgorithm.values.byName(a as String),
            }
          : d.allowedAlgorithms,
      minimumRsaBits: json['minimumRsaBits'] as int? ?? d.minimumRsaBits,
      registrationChallengeTtl: seconds(
          'registrationChallengeTtlSeconds', d.registrationChallengeTtl),
      loginNonceTtl: seconds('loginNonceTtlSeconds', d.loginNonceTtl),
      sessionTtl: seconds('sessionTtlSeconds', d.sessionTtl),
    );
  }

  /// Reject registrations without a verified Android key attestation.
  ///
  /// On (default): iOS, macOS and Windows cannot register, because they
  /// have no per-key attestation. Off: they register with trust tier
  /// "Not attested", and an Android chain that fails verification is
  /// accepted as "Untrusted" instead of being rejected.
  final bool requireAttestation;

  /// Key security levels accepted from an attestation (never `Software`).
  final Set<SecurityLevel> allowedSecurityLevels;

  /// Package name the attestation must name, or `null` to only report it.
  final String? expectedPackage;

  /// Fail (instead of warn) on an unlocked bootloader or unverified boot.
  final bool requireLockedBootloader;

  /// Signature algorithms a device key may use. The default is every
  /// algorithm the plugin signs with.
  ///
  /// Removing one stops new keys of that kind from being registered, and
  /// sign-in with an existing one is rejected with
  /// `ServerErrors.upgradeRequired` until the device upgrades its key
  /// (`/devices/rotate/*`).
  final Set<SignatureAlgorithm> allowedAlgorithms;

  /// Smallest RSA modulus accepted, in bits. Raise it to 3072 to retire
  /// RSA-2048 keys while still accepting RSA-3072.
  final int minimumRsaBits;

  /// How long a registration or recovery attestation challenge stays
  /// valid. It is consumed only when the registration succeeds, so a
  /// failed upload can be retried with the same key within this window.
  ///
  /// A key-rotation nonce lives as long, because it is the new key's
  /// attestation challenge too; unlike the others it is consumed on first
  /// use.
  final Duration registrationChallengeTtl;

  /// How long a login nonce stays valid. Consumed on first use.
  final Duration loginNonceTtl;

  /// Session lifetime.
  final Duration sessionTtl;

  /// The attestation-verifier policy this maps to.
  AttestationPolicy toAttestationPolicy() => AttestationPolicy(
        expectedPackageName: expectedPackage,
        requireLockedBootloader: requireLockedBootloader,
        allowedSecurityLevels: allowedSecurityLevels,
      );

  /// Why [key] is not acceptable as a device key, or `null` if it is.
  ///
  /// A key is acceptable when the algorithm the plugin signs with for it
  /// ([SignatureAlgorithm.defaultFor]) is in [allowedAlgorithms] and, for an
  /// RSA key, the modulus has at least [minimumRsaBits] bits.
  String? keyProblem(ParsedPublicKey key) {
    final algorithm = SignatureAlgorithm.defaultFor(key);
    if (algorithm == null) {
      return 'The server cannot verify ${key.description} keys.';
    }
    if (!allowedAlgorithms.contains(algorithm)) {
      return 'The algorithm policy does not accept ${algorithm.label} '
          '(${key.description} keys); it accepts '
          '${allowedAlgorithms.map((a) => a.label).join(', ')}.';
    }
    if (key is RsaPublicKeyInfo && key.keySizeBits < minimumRsaBits) {
      return 'The algorithm policy requires RSA keys of at least '
          '$minimumRsaBits bits, not ${key.description}.';
    }
    return null;
  }

  /// Copy with changes. Pass [clearExpectedPackage] to stop checking the
  /// package name.
  ServerPolicy copyWith({
    bool? requireAttestation,
    Set<SecurityLevel>? allowedSecurityLevels,
    String? expectedPackage,
    bool clearExpectedPackage = false,
    bool? requireLockedBootloader,
    Set<SignatureAlgorithm>? allowedAlgorithms,
    int? minimumRsaBits,
    Duration? registrationChallengeTtl,
    Duration? loginNonceTtl,
    Duration? sessionTtl,
  }) =>
      ServerPolicy(
        requireAttestation: requireAttestation ?? this.requireAttestation,
        allowedSecurityLevels:
            allowedSecurityLevels ?? this.allowedSecurityLevels,
        expectedPackage: clearExpectedPackage
            ? null
            : expectedPackage ?? this.expectedPackage,
        requireLockedBootloader:
            requireLockedBootloader ?? this.requireLockedBootloader,
        allowedAlgorithms: allowedAlgorithms ?? this.allowedAlgorithms,
        minimumRsaBits: minimumRsaBits ?? this.minimumRsaBits,
        registrationChallengeTtl:
            registrationChallengeTtl ?? this.registrationChallengeTtl,
        loginNonceTtl: loginNonceTtl ?? this.loginNonceTtl,
        sessionTtl: sessionTtl ?? this.sessionTtl,
      );

  /// One line for the audit log.
  String describe() => [
        'requireAttestation=$requireAttestation',
        'levels=${allowedSecurityLevels.map((l) => l.label).join('+')}',
        'package=${expectedPackage ?? '(not checked)'}',
        'lockedBootloader=${requireLockedBootloader ? 'required' : 'warn'}',
        'algorithms=${allowedAlgorithms.map((a) => a.label).join('+')}',
        'minRsaBits=$minimumRsaBits',
        'nonceTtl=${loginNonceTtl.inSeconds}s',
      ].join(', ');

  /// JSON form.
  Map<String, dynamic> toJson() => {
        'requireAttestation': requireAttestation,
        'allowedSecurityLevels': [
          for (final l in allowedSecurityLevels) l.name,
        ],
        'expectedPackage': expectedPackage,
        'requireLockedBootloader': requireLockedBootloader,
        'allowedAlgorithms': [for (final a in allowedAlgorithms) a.name],
        'minimumRsaBits': minimumRsaBits,
        'registrationChallengeTtlSeconds': registrationChallengeTtl.inSeconds,
        'loginNonceTtlSeconds': loginNonceTtl.inSeconds,
        'sessionTtlSeconds': sessionTtl.inSeconds,
      };
}

/// How strong a device key is, for refusing downgrades when a key is
/// replaced (`/devices/rotate/finish`). A new key may not rank lower than
/// the key it replaces; an equal rank is a plain re-enrollment.
///
/// | Rank | Keys |
/// |---|---|
/// | 0 | unsupported, or not a signing key (X-Wing only decrypts) |
/// | 1 | RSA below 3072 bits |
/// | 2 | EC P-256, RSA of 3072 bits or more |
/// | 3 | EC P-384 |
/// | 4 | ML-DSA-65 |
/// | 5 | ML-DSA-87 |
int keyStrengthRank(ParsedPublicKey key) => switch (key) {
      UnsupportedPublicKey() || XWingPublicKeyInfo() => 0,
      RsaPublicKeyInfo(keySizeBits: final bits) => bits < 3072 ? 1 : 2,
      EcPublicKeyInfo(curve: EcCurve.p256) => 2,
      EcPublicKeyInfo(curve: EcCurve.p384) => 3,
      MlDsaPublicKeyInfo(parameterSet: MlDsaParameterSet.mlDsa65) => 4,
      MlDsaPublicKeyInfo(parameterSet: MlDsaParameterSet.mlDsa87) => 5,
    };

/// Composable regulatory and security compliance frameworks.
///
/// Combine one or more frameworks with a [ComplianceRegion] using
/// `ComplianceConfig.forRegion` or `CompliancePolicy.merge` (strictest-wins).
enum ComplianceFramework {
  /// European Union / EEA General Data Protection Regulation (GDPR).
  gdpr,

  /// United Kingdom General Data Protection Regulation (UK GDPR).
  ukGdpr,

  /// EU Payment Services Directive 2 Strong Customer Authentication (PSD2 SCA).
  psd2Sca,

  /// Payment Card Industry Data Security Standard (PCI DSS).
  pciDss,

  /// California Consumer Privacy Act / California Privacy Rights Act (CCPA/CPRA).
  ccpaCpra,

  /// Illinois Biometric Information Privacy Act (BIPA).
  bipa,

  /// US Health Insurance Portability and Accountability Act (HIPAA).
  hipaa,

  /// NIST SP 800-63 Authenticator Assurance Level 3 (AAL3).
  nist80063Aal3,

  /// Swiss Federal Act on Data Protection (FADP).
  fadp,

  /// Canadian Personal Information Protection and Electronic Documents Act (PIPEDA).
  pipeda,

  /// Brazilian Lei Geral de Proteção de Dados (LGPD).
  lgpd,

  /// Indian Digital Personal Data Protection Act (DPDP Act).
  dpdp,

  /// Singapore Personal Data Protection Act (PDPA).
  pdpa,

  /// Japanese Act on the Protection of Personal Information (APPI).
  appi,

  /// South Korean Personal Information Protection Act (PIPA).
  pipa,

  /// Australian Privacy Act 1988.
  australiaPrivacyAct,

  /// Personal Information Protection Law of the PRC (PIPL).
  pipl,

  /// UAE Federal Decree-Law No. 45/2021 on Personal Data Protection (PDPL).
  uaePdpl,

  /// Dubai International Financial Centre (DIFC) Data Protection Law No. 5/2020.
  difcDpl,

  /// Abu Dhabi Global Market (ADGM) Data Protection Regulations 2021.
  adgmDpr,

  /// Saudi Arabia Personal Data Protection Law (PDPL, Royal Decree M/19 as
  /// amended by M/148).
  saudiPdpl,

  /// Saudi Central Bank (SAMA) Cyber Security Framework composable overlay.
  samaCsf,

  /// South African Protection of Personal Information Act No. 4/2013 (POPIA).
  popia,

  /// Mexican Federal Law on Protection of Personal Data Held by Private
  /// Parties (LFPDPPP, including the 2025 reform).
  lfpdppp,

  /// New Zealand Privacy Act 2020 and Biometric Processing Privacy Code 2025.
  nzPrivacyAct,

  /// Indonesian Law No. 27 of 2022 on Personal Data Protection (UU PDP).
  indonesiaPdp,

  /// Malaysian Personal Data Protection Act 2010 as amended by the PDPA
  /// (Amendment) Act 2024.
  malaysiaPdpa,

  /// Thailand Personal Data Protection Act B.E. 2562 (PDPA).
  thailandPdpa,

  /// Hong Kong Personal Data (Privacy) Ordinance (Cap. 486, PDPO) and PCPD
  /// Guidance on Collection and Use of Biometric Data.
  hkPdpo,

  /// Turkish Law No. 6698 on the Protection of Personal Data (KVKK, including
  /// the 2024 amendments).
  kvkk,

  /// Israeli Protection of Privacy Law 5741-1981 (including Amendment 13) and
  /// Data Security Regulations 2017.
  israelPpl,
}

/// Supported compliance regions mapped from ISO-3166-1 alpha-2 and selected
/// ISO-3166-2 subdivision codes.
enum ComplianceRegion {
  /// No regional compliance restrictions applied (default legacy behavior).
  unrestricted,

  /// European Union and European Economic Area (EU-27 + IS, LI, NO).
  eu,

  /// United Kingdom.
  uk,

  /// Switzerland.
  switzerland,

  /// United States (federal and state subdivisions such as `US-CA`, `US-IL`).
  us,

  /// Canada (including provincial subdivisions such as `CA-QC`).
  canada,

  /// Brazil.
  brazil,

  /// India.
  india,

  /// Singapore.
  singapore,

  /// Japan.
  japan,

  /// South Korea.
  southKorea,

  /// Australia.
  australia,

  /// China (mainland; distinct from Hong Kong and Taiwan).
  china,

  /// United Arab Emirates (federal mainland plus `AE-DIFC` and `AE-ADGM`).
  uae,

  /// Saudi Arabia.
  saudiArabia,

  /// South Africa.
  southAfrica,

  /// Mexico.
  mexico,

  /// New Zealand.
  newZealand,

  /// Indonesia.
  indonesia,

  /// Malaysia.
  malaysia,

  /// Thailand.
  thailand,

  /// Hong Kong (distinct from mainland China and Taiwan).
  hongKong,

  /// Turkey.
  turkey,

  /// Israel.
  israel;

  static const Set<String> _euEeaCodes = <String>{
    // EU-27
    'AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR', 'DE', 'GR',
    'HU', 'IE', 'IT', 'LV', 'LT', 'LU', 'MT', 'NL', 'PL', 'PT', 'RO', 'SK',
    'SI', 'ES', 'SE',
    // EEA (non-EU)
    'IS', 'LI', 'NO',
    // Aggregate aliases
    'EU', 'EEA',
  };

  static const Set<String> _usSubdivisionCodes = <String>{
    // 50 states
    'US-AL', 'US-AK', 'US-AZ', 'US-AR', 'US-CA', 'US-CO', 'US-CT', 'US-DE',
    'US-FL', 'US-GA', 'US-HI', 'US-ID', 'US-IL', 'US-IN', 'US-IA', 'US-KS',
    'US-KY', 'US-LA', 'US-ME', 'US-MD', 'US-MA', 'US-MI', 'US-MN', 'US-MS',
    'US-MO', 'US-MT', 'US-NE', 'US-NV', 'US-NH', 'US-NJ', 'US-NM', 'US-NY',
    'US-NC', 'US-ND', 'US-OH', 'US-OK', 'US-OR', 'US-PA', 'US-RI', 'US-SC',
    'US-SD', 'US-TN', 'US-TX', 'US-UT', 'US-VT', 'US-VA', 'US-WA', 'US-WV',
    'US-WI', 'US-WY',
    // District of Columbia and inhabited territories
    'US-DC', 'US-AS', 'US-GU', 'US-MP', 'US-PR', 'US-VI',
  };

  /// Canonical ISO/identifier code for this region.
  String get code {
    switch (this) {
      case ComplianceRegion.unrestricted:
        return 'UNRESTRICTED';
      case ComplianceRegion.eu:
        return 'EU';
      case ComplianceRegion.uk:
        return 'GB';
      case ComplianceRegion.switzerland:
        return 'CH';
      case ComplianceRegion.us:
        return 'US';
      case ComplianceRegion.canada:
        return 'CA';
      case ComplianceRegion.brazil:
        return 'BR';
      case ComplianceRegion.india:
        return 'IN';
      case ComplianceRegion.singapore:
        return 'SG';
      case ComplianceRegion.japan:
        return 'JP';
      case ComplianceRegion.southKorea:
        return 'KR';
      case ComplianceRegion.australia:
        return 'AU';
      case ComplianceRegion.china:
        return 'CN';
      case ComplianceRegion.uae:
        return 'AE';
      case ComplianceRegion.saudiArabia:
        return 'SA';
      case ComplianceRegion.southAfrica:
        return 'ZA';
      case ComplianceRegion.mexico:
        return 'MX';
      case ComplianceRegion.newZealand:
        return 'NZ';
      case ComplianceRegion.indonesia:
        return 'ID';
      case ComplianceRegion.malaysia:
        return 'MY';
      case ComplianceRegion.thailand:
        return 'TH';
      case ComplianceRegion.hongKong:
        return 'HK';
      case ComplianceRegion.turkey:
        return 'TR';
      case ComplianceRegion.israel:
        return 'IL';
    }
  }

  /// Human-readable name for this region.
  String get displayName {
    switch (this) {
      case ComplianceRegion.unrestricted:
        return 'Unrestricted';
      case ComplianceRegion.eu:
        return 'European Union / EEA';
      case ComplianceRegion.uk:
        return 'United Kingdom';
      case ComplianceRegion.switzerland:
        return 'Switzerland';
      case ComplianceRegion.us:
        return 'United States';
      case ComplianceRegion.canada:
        return 'Canada';
      case ComplianceRegion.brazil:
        return 'Brazil';
      case ComplianceRegion.india:
        return 'India';
      case ComplianceRegion.singapore:
        return 'Singapore';
      case ComplianceRegion.japan:
        return 'Japan';
      case ComplianceRegion.southKorea:
        return 'South Korea';
      case ComplianceRegion.australia:
        return 'Australia';
      case ComplianceRegion.china:
        return 'China';
      case ComplianceRegion.uae:
        return 'United Arab Emirates';
      case ComplianceRegion.saudiArabia:
        return 'Saudi Arabia';
      case ComplianceRegion.southAfrica:
        return 'South Africa';
      case ComplianceRegion.mexico:
        return 'Mexico';
      case ComplianceRegion.newZealand:
        return 'New Zealand';
      case ComplianceRegion.indonesia:
        return 'Indonesia';
      case ComplianceRegion.malaysia:
        return 'Malaysia';
      case ComplianceRegion.thailand:
        return 'Thailand';
      case ComplianceRegion.hongKong:
        return 'Hong Kong';
      case ComplianceRegion.turkey:
        return 'Turkey';
      case ComplianceRegion.israel:
        return 'Israel';
    }
  }

  /// Default compliance frameworks associated with this region.
  Set<ComplianceFramework> get defaultFrameworks {
    switch (this) {
      case ComplianceRegion.unrestricted:
        return const <ComplianceFramework>{};
      case ComplianceRegion.eu:
        return const <ComplianceFramework>{ComplianceFramework.gdpr};
      case ComplianceRegion.uk:
        return const <ComplianceFramework>{ComplianceFramework.ukGdpr};
      case ComplianceRegion.switzerland:
        return const <ComplianceFramework>{ComplianceFramework.fadp};
      case ComplianceRegion.us:
        return const <ComplianceFramework>{
          ComplianceFramework.ccpaCpra,
          ComplianceFramework.bipa,
        };
      case ComplianceRegion.canada:
        return const <ComplianceFramework>{ComplianceFramework.pipeda};
      case ComplianceRegion.brazil:
        return const <ComplianceFramework>{ComplianceFramework.lgpd};
      case ComplianceRegion.india:
        return const <ComplianceFramework>{ComplianceFramework.dpdp};
      case ComplianceRegion.singapore:
        return const <ComplianceFramework>{ComplianceFramework.pdpa};
      case ComplianceRegion.japan:
        return const <ComplianceFramework>{ComplianceFramework.appi};
      case ComplianceRegion.southKorea:
        return const <ComplianceFramework>{ComplianceFramework.pipa};
      case ComplianceRegion.australia:
        return const <ComplianceFramework>{
          ComplianceFramework.australiaPrivacyAct,
        };
      case ComplianceRegion.china:
        return const <ComplianceFramework>{ComplianceFramework.pipl};
      case ComplianceRegion.uae:
        return const <ComplianceFramework>{ComplianceFramework.uaePdpl};
      case ComplianceRegion.saudiArabia:
        return const <ComplianceFramework>{ComplianceFramework.saudiPdpl};
      case ComplianceRegion.southAfrica:
        return const <ComplianceFramework>{ComplianceFramework.popia};
      case ComplianceRegion.mexico:
        return const <ComplianceFramework>{ComplianceFramework.lfpdppp};
      case ComplianceRegion.newZealand:
        return const <ComplianceFramework>{ComplianceFramework.nzPrivacyAct};
      case ComplianceRegion.indonesia:
        return const <ComplianceFramework>{ComplianceFramework.indonesiaPdp};
      case ComplianceRegion.malaysia:
        return const <ComplianceFramework>{ComplianceFramework.malaysiaPdpa};
      case ComplianceRegion.thailand:
        return const <ComplianceFramework>{ComplianceFramework.thailandPdpa};
      case ComplianceRegion.hongKong:
        return const <ComplianceFramework>{ComplianceFramework.hkPdpo};
      case ComplianceRegion.turkey:
        return const <ComplianceFramework>{ComplianceFramework.kvkk};
      case ComplianceRegion.israel:
        return const <ComplianceFramework>{ComplianceFramework.israelPpl};
    }
  }

  /// Parses an ISO-3166-1 alpha-2 code or supported subdivision code
  /// (case-insensitive, trimmed). Returns `null` for unknown codes.
  static ComplianceRegion? tryFromCode(String code) {
    final normalized = code.trim().toUpperCase();
    if (normalized.isEmpty) {
      return null;
    }
    if (_euEeaCodes.contains(normalized)) {
      return ComplianceRegion.eu;
    }
    if (normalized == 'GB' || normalized == 'UK') {
      return ComplianceRegion.uk;
    }
    if (normalized == 'CH') {
      return ComplianceRegion.switzerland;
    }
    if (normalized == 'US' || _usSubdivisionCodes.contains(normalized)) {
      return ComplianceRegion.us;
    }
    if (normalized == 'CA' || normalized == 'CA-QC') {
      return ComplianceRegion.canada;
    }
    if (normalized == 'BR') {
      return ComplianceRegion.brazil;
    }
    if (normalized == 'IN') {
      return ComplianceRegion.india;
    }
    if (normalized == 'SG') {
      return ComplianceRegion.singapore;
    }
    if (normalized == 'JP') {
      return ComplianceRegion.japan;
    }
    if (normalized == 'KR') {
      return ComplianceRegion.southKorea;
    }
    if (normalized == 'AU') {
      return ComplianceRegion.australia;
    }
    if (normalized == 'CN') {
      return ComplianceRegion.china;
    }
    if (normalized == 'AE' ||
        normalized == 'AE-DIFC' ||
        normalized == 'AE-ADGM') {
      return ComplianceRegion.uae;
    }
    if (normalized == 'SA') {
      return ComplianceRegion.saudiArabia;
    }
    if (normalized == 'ZA') {
      return ComplianceRegion.southAfrica;
    }
    if (normalized == 'MX') {
      return ComplianceRegion.mexico;
    }
    if (normalized == 'NZ') {
      return ComplianceRegion.newZealand;
    }
    if (normalized == 'ID') {
      return ComplianceRegion.indonesia;
    }
    if (normalized == 'MY') {
      return ComplianceRegion.malaysia;
    }
    if (normalized == 'TH') {
      return ComplianceRegion.thailand;
    }
    if (normalized == 'HK') {
      return ComplianceRegion.hongKong;
    }
    if (normalized == 'TR') {
      return ComplianceRegion.turkey;
    }
    if (normalized == 'IL') {
      return ComplianceRegion.israel;
    }
    if (normalized == 'UNRESTRICTED' ||
        normalized == 'GLOBAL' ||
        normalized == 'NONE') {
      return ComplianceRegion.unrestricted;
    }
    return null;
  }

  /// Parses an ISO-3166-1 alpha-2 code or supported subdivision code
  /// (case-insensitive, trimmed). Throws [FormatException] for unknown codes
  /// to fail closed.
  static ComplianceRegion fromCode(String code) {
    final region = tryFromCode(code);
    if (region == null) {
      throw FormatException('Unknown compliance region code', code);
    }
    return region;
  }
}

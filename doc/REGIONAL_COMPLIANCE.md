# Regional Compliance & Policy Composition Guide

> This guide documents the regional presets, ISO-3166 region mappings,
> composable framework overlays, and custom policy API in
> `biometric_signature` 14.4.0 and later. These controls provide technical
> guardrails aligned to regional privacy and security standards. They do **not**
> constitute legal advice or certify compliance in any jurisdiction.

See [`GDPR_COMPLIANCE.md`](GDPR_COMPLIANCE.md) for the GDPR article-by-article
mapping and DPIA inputs, [`PCI_DSS_COMPLIANCE.md`](PCI_DSS_COMPLIANCE.md) for
the PCI DSS v4.0.1 requirement mapping and cryptographic inventory, and
[`../SECURITY.md`](../SECURITY.md) for disclosure and supply-chain checks.

---

## 1. Worldwide Region Matrix (`ComplianceRegion`)

`ComplianceRegion.fromCode(code)` trims and upper-cases input and **throws
`FormatException` on unknown codes** (fail-closed).
`ComplianceRegion.tryFromCode(code)` returns `null` for unknown codes.

| `ComplianceRegion` | Canonical `.code` | Accepted Input Codes (`fromCode` / `forRegionCode`) | Default `ComplianceFramework` | Baseline Enforcement Flags | Retention Advisory |
| --- | --- | --- | --- | --- | --- |
| `unrestricted` | `UNRESTRICTED` | `UNRESTRICTED`, `GLOBAL`, `NONE` | *(none)* | All `false` (100% legacy behavior; fast path when `auditSink == null`) | `null` |
| `eu` | `EU` | **EU-27:** `AT`, `BE`, `BG`, `HR`, `CY`, `CZ`, `DK`, `EE`, `FI`, `FR`, `DE`, `GR`, `HU`, `IE`, `IT`, `LV`, `LT`, `LU`, `MT`, `NL`, `PL`, `PT`, `RO`, `SK`, `SI`, `ES`, `SE`<br>**EEA (non-EU):** `IS`, `LI`, `NO`<br>**Aliases:** `EU`, `EEA` | `gdpr` | Privacy baseline\* | `null` |
| `uk` | `GB` | `GB`, `UK` | `ukGdpr` | Privacy baseline\* | `null` |
| `switzerland` | `CH` | `CH` | `fadp` (FADP / revDSG) | Privacy baseline\* | `null` |
| `us` | `US` | `US` + 50 states (`US-AL`, `US-AK`, `US-AZ`, `US-AR`, `US-CA`, `US-CO`, `US-CT`, `US-DE`, `US-FL`, `US-GA`, `US-HI`, `US-ID`, `US-IL`, `US-IN`, `US-IA`, `US-KS`, `US-KY`, `US-LA`, `US-ME`, `US-MD`, `US-MA`, `US-MI`, `US-MN`, `US-MS`, `US-MO`, `US-MT`, `US-NE`, `US-NV`, `US-NH`, `US-NJ`, `US-NM`, `US-NY`, `US-NC`, `US-ND`, `US-OH`, `US-OK`, `US-OR`, `US-PA`, `US-RI`, `US-SC`, `US-SD`, `US-TN`, `US-TX`, `US-UT`, `US-VT`, `US-VA`, `US-WA`, `US-WV`, `US-WI`, `US-WY`) + `US-DC`, `US-AS`, `US-GU`, `US-MP`, `US-PR`, `US-VI` | `ccpaCpra`, `bipa` *(see subdivision notes below)* | Privacy baseline\* | **1095 days** (3 years) for `US` / `US-IL` / most states; `null` for `US-CA` |
| `canada` | `CA` | `CA`, `CA-QC` | `pipeda` | Privacy baseline\* | `null` |
| `brazil` | `BR` | `BR` | `lgpd` | Privacy baseline\* | `null` |
| `india` | `IN` | `IN` | `dpdp` | Privacy baseline\* | `null` |
| `singapore` | `SG` | `SG` | `pdpa` | Privacy baseline\* | `null` |
| `japan` | `JP` | `JP` | `appi` | Privacy baseline\* | `null` |
| `southKorea` | `KR` | `KR` | `pipa` | Privacy baseline\* | `null` |
| `australia` | `AU` | `AU` | `australiaPrivacyAct` | Privacy baseline\* | `null` |
| `china` | `CN` | `CN` | `pipl` | Privacy baseline\* | `null` |
| `uae` | `AE` | `AE`, `AE-DIFC`, `AE-ADGM` | `uaePdpl` *(see free-zone notes below)* | Privacy baseline\* | `null` |
| `saudiArabia` | `SA` | `SA` | `saudiPdpl` | Privacy baseline\* | `null` |
| `southAfrica` | `ZA` | `ZA` | `popia` | Privacy baseline\* | `null` |
| `mexico` | `MX` | `MX` | `lfpdppp` | Privacy baseline\* | `null` |
| `newZealand` | `NZ` | `NZ` | `nzPrivacyAct` | Privacy baseline\* | `null` |
| `indonesia` | `ID` | `ID` | `indonesiaPdp` | Privacy baseline\* | `null` |
| `malaysia` | `MY` | `MY` | `malaysiaPdpa` | Privacy baseline\* | `null` |
| `thailand` | `TH` | `TH` | `thailandPdpa` | Privacy baseline\* | `null` |
| `hongKong` | `HK` | `HK` | `hkPdpo` | Privacy baseline\* | `null` |
| `turkey` | `TR` | `TR` | `kvkk` | Privacy baseline\* | `null` |
| `israel` | `IL` | `IL` | `israelPpl` | Privacy baseline\* | `null` |

\* **Privacy baseline** sets:
- `requireAuthentication: true`
- `requireBiometricEnrollmentBinding: true`
- `forbidLegacyRsaPkcs1: true`
- `forbidPiiInMetadata: true`
- `requireExplicitConsent: true`
- `preferHardwareKeyTypes: true` (supplies `[KeyType.mlDsa65, KeyType.ecdsaP256, KeyType.rsa3072, KeyType.rsa2048]` when `CreateKeysConfig.keyTypes` is `null`)
- Leaves `requireHardwareBacked: false`, `requireUnlockedDevice: false`, `forbidDeviceCredentialsFallback: false`, and `forbidImmutableStringDecrypt: false`. Enrollment binding still rules out keys that allow device credentials and platforms that cannot bind a key to the current enrollment. Compose security overlays (`pciDss`, `psd2Sca`, `nist80063Aal3`, `samaCsf`, `hipaa`) or `policyOverrides` when stricter device guarantees are required.

### Notable Subdivision & National Nuances

- **US (`ComplianceConfig.forRegionCode`):**
  - `US-CA` applies `CompliancePolicy.forFramework(ComplianceFramework.ccpaCpra)` only (`{ccpaCpra}`, no 1095-day advisory).
  - `US-IL` applies `CompliancePolicy.forFramework(ComplianceFramework.bipa)` only (`{bipa}`, 1095-day / 3-year retention advisory aligned to Illinois BIPA § 15(a) retention limits).
  - `US` and all other supported `US-*` codes apply `CompliancePolicy.forRegion(ComplianceRegion.us)` (`{ccpaCpra, bipa}`, 1095-day advisory) as a conservative cross-state baseline covering California CCPA/CPRA, Illinois BIPA, and other state biometric privacy statutes (e.g., Texas CUBI, Washington). For US federal/high-assurance authentication, compose `ComplianceFramework.nist80063Aal3`.
- **Canada (`CA-QC`):** Maps to `ComplianceRegion.canada` (`{pipeda}`). Quebec Law 25 imposes additional obligations (e.g., biometric database notice/registration with the CAI, privacy impact assessments, and stricter consent rules) that host apps must evaluate separately with counsel alongside the plugin's privacy baseline.
- **EU/EEA:** All 27 EU member states, the 3 EEA states (`IS`, `LI`, `NO`), and aggregate aliases (`EU`, `EEA`) map to `ComplianceRegion.eu` (`{gdpr}`). Note that EU payment services also require Strong Customer Authentication — compose `ComplianceFramework.psd2Sca`.
- **China (`CN` — PIPL):** Maps to `ComplianceRegion.china` (`{pipl}`), aligned to the Personal Information Protection Law of the PRC. Under PIPL, biometric data is sensitive personal information subject to specific-purpose/strict-necessity checks and separate consent (Arts. 28–30), erasure duties (Art. 47), and technical security measures (Art. 51). Host apps remain responsible for cross-border transfer assessments/mechanisms where applicable (Arts. 38–40); the plugin itself performs zero network I/O and stores keys and metadata locally on-device. Note that `CN` is distinct from `HK` (which has its own `ComplianceRegion.hongKong` / `hkPdpo` preset) and from `TW` (not mapped).
- **UAE (`ComplianceConfig.forRegionCode`):**
  - `AE` maps to `ComplianceRegion.uae` (`{uaePdpl}`, Federal Decree-Law No. 45 of 2021 on the Protection of Personal Data).
  - `AE-DIFC` routes to `CompliancePolicy.forFramework(ComplianceFramework.difcDpl)` (`{difcDpl}`, DIFC Data Protection Law No. 5 of 2020).
  - `AE-ADGM` routes to `CompliancePolicy.forFramework(ComplianceFramework.adgmDpr)` (`{adgmDpr}`, ADGM Data Protection Regulations 2021).
  - All three regimes apply the privacy baseline covering sensitive biometric data safeguards, explicit consent, access/erasure support, and security controls. Because the financial free zones (`DIFC`, `ADGM`) operate distinct supervisory and cross-border transfer frameworks from the UAE federal mainland, host apps must select the matching code and verify local registration, DPO, retention, and transfer requirements independently with legal counsel.
- **Saudi Arabia (`SA` — PDPL & SAMA CSF):** Maps to `ComplianceRegion.saudiArabia` (`{saudiPdpl}`), aligned to Saudi Arabia's Personal Data Protection Law (Royal Decree M/19 as amended by M/148). Under PDPL, biometric data is sensitive personal data subject to explicit consent (Art. 5), data minimization (Art. 11), destruction when no longer necessary (Art. 18), and cross-border transfer restrictions (Art. 29; the plugin itself performs zero network I/O and stores keys locally). For Saudi financial institutions regulated by SAMA, compose `ComplianceFramework.samaCsf` (SAMA Cyber Security Framework), which enforces hardware-backed keys, unlocked-device gating, and no device-credential fallback — see the platform trade-off note in Section 2 regarding Windows Hello, Apple RSA, and Android API < 28 behavior.
- **South Africa (`ZA` — POPIA):** Maps to `ComplianceRegion.southAfrica` (`{popia}`), aligned to the Protection of Personal Information Act, 2013 (Act No. 4 of 2013). Under POPIA, biometric information is special personal information generally prohibited unless an exception such as consent or authorization applies (Secs. 26–27); the Act also covers retention/destruction (Sec. 14), security safeguards (Sec. 19), access/deletion rights (Secs. 23–24), and cross-border transfers (Sec. 72; the plugin performs zero network I/O and stores keys locally). Host apps must evaluate Information Regulator guidance and prior-authorization duties independently with legal counsel.
- **Mexico (`MX` — LFPDPPP):** Maps to `ComplianceRegion.mexico` (`{lfpdppp}`), aligned to Mexico's Federal Law on Protection of Personal Data Held by Private Parties (*Ley Federal de Protección de Datos Personales en Posesión de los Particulares*, including its 2025 reform). Under LFPDPPP, biometric data may be treated as sensitive personal data requiring express consent and a clear privacy notice (*aviso de privacidad*), alongside security measures and ARCO rights (access, rectification, cancellation, and opposition) — host apps can support access, cancellation, and consent withdrawal workflows via `exportKeyInventory`, `eraseAllUserData`, and `revokeConsent`, while verifying notice, supervisory, and transfer obligations independently with counsel.
- **New Zealand (`NZ` — Privacy Act 2020 & Biometric Processing Privacy Code 2025):** Maps to `ComplianceRegion.newZealand` (`{nzPrivacyAct}`). Alongside the Privacy Act 2020, New Zealand's Biometric Processing Privacy Code 2025 sets stricter biometric-specific expectations around necessity/proportionality, transparency/notice (Rule 3), storage and security safeguards (Rule 5), access (Rule 6), retention limits (Rule 9), and purpose limits (Rule 10). Because the plugin relies exclusively on OS-level hardware biometric verification and never accesses, stores, or exports raw biometric templates, host apps keep biometric processing isolated on-device — though they must still assess necessity, notice, alternative-means, and retention obligations independently with legal counsel.
- **Indonesia (`ID` — UU PDP):** Maps to `ComplianceRegion.indonesia` (`{indonesiaPdp}`), aligned to Law No. 27 of 2022 on Personal Data Protection (*Undang-Undang Pelindungan Data Pribadi*). Under UU PDP, biometric data is specific personal data (Art. 4(2)) requiring a lawful basis such as explicit consent (Art. 20), technical and organizational security safeguards (Arts. 35–39), and erasure/destruction support (Arts. 43–44). Host apps must evaluate data protection impact assessments, DPO obligations, notification timelines, and cross-border transfer requirements independently with legal counsel.
- **Malaysia (`MY` — PDPA 2010 / 2024 Amendment):** Maps to `ComplianceRegion.malaysia` (`{malaysiaPdpa}`), aligned to Malaysia's Personal Data Protection Act 2010 as amended by the Personal Data Protection (Amendment) Act 2024. The 2024 amendment explicitly classifies biometric data as sensitive personal data requiring explicit consent, introduces mandatory breach notification and DPO appointment duties, and reinforces security and deletion obligations. Host apps must evaluate regulatory guidance, breach timelines, DPO thresholds, and cross-border transfer conditions independently with legal counsel.
- **Thailand (`TH` — PDPA B.E. 2562):** Maps to `ComplianceRegion.thailand` (`{thailandPdpa}`), aligned to Thailand's Personal Data Protection Act B.E. 2562 (2019). Under the PDPA, biometric data is sensitive personal data requiring explicit consent unless a statutory exemption applies (Sec. 26); the Act also covers data-subject access and erasure rights (Secs. 30–33) and appropriate security safeguards (Sec. 37). Host apps must evaluate PDPC sub-regulations, breach notification rules, and cross-border transfer requirements independently with legal counsel.
- **Hong Kong (`HK` — PDPO):** Maps to `ComplianceRegion.hongKong` (`{hkPdpo}`), aligned to Hong Kong's Personal Data (Privacy) Ordinance (Cap. 486) and the PCPD's *Guidance on Collection and Use of Biometric Data* (distinct from mainland `CN` / PIPL). The six Data Protection Principles cover purpose/manner of collection (DPP1), accuracy/retention (DPP2), prescribed-consent use limits (DPP3), security safeguards (DPP4), transparency (DPP5), and access/correction (DPP6). Host apps must evaluate proportionality, alternative-means, and cross-border guidance independently with legal counsel.
- **Turkey (`TR` — KVKK):** Maps to `ComplianceRegion.turkey` (`{kvkk}`), aligned to Turkey's Law No. 6698 on the Protection of Personal Data (*Kişisel Verilerin Korunması Kanunu*, including its 2024 amendments). Under KVKK, biometric data is special-category personal data requiring a valid legal condition such as explicit consent (Art. 6), alongside erasure/destruction duties (Art. 7), revised cross-border transfer mechanisms (Art. 9; the plugin itself performs zero network I/O and stores keys locally), and technical/administrative security measures (Art. 12). Host apps must evaluate VERBIS registration, Board decisions, and transfer safeguards independently with legal counsel.
- **Israel (`IL` — PPL & Data Security Regulations):** Maps to `ComplianceRegion.israel` (`{israelPpl}`), aligned to Israel's Protection of Privacy Law, 5741-1981 (including Amendment 13) and the Protection of Privacy Regulations (Data Security), 5777-2017. Israel holds an EU GDPR adequacy decision; under Amendment 13 and the Data Security Regulations, biometric data is treated as specially sensitive information subject to heightened security-level classifications, access/erasure rights, and governance controls. Host apps must verify database-security tiering, DPO/notice duties, and PPA guidance independently with legal counsel.
- **India (DPDP Act 2023), Brazil (LGPD), Singapore (PDPA), Japan (APPI), South Korea (PIPA), Australia (Privacy Act 1988 / APPs), Switzerland (FADP / revDSG), UK (UK GDPR):** All map to the privacy baseline with their respective `ComplianceFramework` tag so audit events, inventories, and erasure receipts record the active regime accurately. Verify local rules on explicit vs. deemed consent, data localization, retention, and regulatory notification independently with legal counsel.

---

## 2. Composable Framework Overlays (`ComplianceFramework`)

All 31 values of `ComplianceFramework` and their `CompliancePolicy.forFramework(...)` flags:

| `ComplianceFramework` | Auth Req. | Hardware Backed | Unlocked Device | Enrollment Binding | No Device Cred. Fallback | No Legacy PKCS#1 | No String Decrypt | No PII in Metadata | Explicit Consent | Prefer HW KeyTypes | Retention Advisory |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `gdpr` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| `ukGdpr` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| `fadp` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| `ccpaCpra` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| `bipa` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | 1095 days |
| `pipeda` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| `lgpd` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| `dpdp` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| `pdpa` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| `appi` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| `pipa` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| `australiaPrivacyAct` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| `pipl` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| `uaePdpl` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| `difcDpl` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| `adgmDpr` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| `saudiPdpl` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| `popia` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| `lfpdppp` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| `nzPrivacyAct` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| `indonesiaPdp` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| `malaysiaPdpa` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| `thailandPdpa` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| `hkPdpo` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| `kvkk` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| `israelPpl` | Yes | — | — | Yes | — | Yes | — | Yes | Yes | Yes | — |
| **`pciDss`** | **Yes** | **Yes** | **Yes** | **Yes** | — | **Yes** | — | **Yes** | — | **Yes** | — |
| **`psd2Sca`** | **Yes** | **Yes** | — | **Yes** | **Yes** | **Yes** | — | — | — | **Yes** | — |
| **`nist80063Aal3`** | **Yes** | **Yes** | **Yes** | **Yes** | **Yes** | **Yes** | — | — | — | **Yes** | — |
| **`samaCsf`** | **Yes** | **Yes** | **Yes** | **Yes** | **Yes** | **Yes** | — | **Yes** | — | **Yes** | — |
| **`hipaa`** | **Yes** | — | **Yes** | **Yes** | — | **Yes** | — | **Yes** | — | **Yes** | — |

*(Note: `forbidImmutableStringDecrypt` defaults to `false` in all presets and overlays. Enable it explicitly via `policyOverrides` or `copyWith` when you want to reject `decrypt()` and require `decryptBytes()` / `withDecryptedBytes()`.)*

### Deploying a stricter policy

Apps that omit initialization and per-instance overrides keep the plugin's
usual defaults. Rebuild the app with matching Dart and native code when upgrading.
Enabling a policy never changes, deletes or silently replaces an existing key.

- `validateCreateKeys` checks the proposed options. It neither verifies consent
  nor inspects an existing key. Enrollment binding requires authentication and
  rules out `useDeviceCredentials: true`. Incompatible options return
  `invalidInput` before creation. Windows Hello cannot guarantee current-set
  binding, so these presets reject key creation on Windows. Unrestricted
  Windows clients can continue using Hello.
- Both signing methods and both decryption methods check required properties
  before key use. The bundled plugins check inside the native operation.
  Android checks the wrapping key as well for hybrid keys. Third-party platform
  implementations use a separate `getKeyInfo` check and must serialize changes
  to the alias themselves. A software key cannot satisfy a hardware requirement.
  This includes the plugin's wrapped Apple RSA keys.
- Missing evidence or an incompatible key blocks use. Handle `notSupported` by
  offering enrollment on a supported device with a **new alias** and
  `failIfExists: true`. Verify the replacement with your server and migrate data
  before retiring the old key. Erasure and inventory remain available even if
  the key cannot be used. A missing key or unreadable inventory can also return
  `keyNotFound` or `notAvailable`.
- Presets change the default key type. Without `keyTypes`, newer devices create
  ML-DSA-65 keys and most others ECDSA P-256, where the plugin otherwise
  creates RSA-2048. Make sure your server verifies both, or set `keyTypes`.
- Overlays check keys and options, not the content you sign. The `psd2Sca`
  overlay doesn't check that a payload names the amount and payee. Your app
  and server must bind both to the approval (dynamic linking).
- Android's unlocked-device setting needs API 28 or later. See the
  [Android 12–14 limitations](PCI_DSS_COMPLIANCE.md#5-known-limitations).
  Before [Android 36.1](https://developer.android.com/reference/android/security/keystore/KeyInfo#isUnlockedDeviceRequired())
  the public getter is unavailable. For new keys that require an unlocked
  device, the plugin attempts to store a local receipt in `noBackupFilesDir`
  bound to the signing public key. It is removed
  with the alias and provides no remote attestation. Keys without
  sufficient evidence need rotation if this property becomes mandatory.

---

## 3. Strictest-Wins Composition Semantics

`CompliancePolicy.merge(CompliancePolicy other)` combines policies deterministically so adding a framework or override can **never weaken** an existing safeguard:

1. **Boolean flags:** Logical **OR** (`this.flag || other.flag`).
2. **`frameworks`:** Set **union** (`{...this.frameworks, ...other.frameworks}`).
3. **`maxKeyRetentionAdvisory`:** **Shortest non-null `Duration`** (`a <= b ? a : b`; if one is `null`, keeps the non-null one).

`ComplianceConfig.forRegion(...)` and `ComplianceConfig.forRegionCode(...)` apply merges in order:
1. Base policy for the region or subdivision, including `US-CA`, `US-IL`, `AE-DIFC` and `AE-ADGM`.
2. Optional `policyOverrides`.
3. Each entry in `additionalFrameworks`.

`CompliancePolicy` copies the caller's framework set into an immutable snapshot.
Use `config.withOverlays(newSet)` to replace optional overlays. This preserves
the original subdivision, overrides, consent settings and audit sink.

Because merging is strictest-wins, passing `policyOverrides: CompliancePolicy(requireAuthentication: false)` **cannot** turn off a flag that the region or framework requires. Use `ComplianceConfig.custom(...)` with `copyWith(...)` only when you intentionally define a standalone policy (and document the risk decision with counsel/assessors).

### Example: EU Payments (`eu` + `pciDss` + `psd2Sca`)

Composing `ComplianceRegion.eu` with `{ComplianceFramework.pciDss, ComplianceFramework.psd2Sca}` yields:
- `frameworks`: `{gdpr, pciDss, psd2Sca}`
- `requireAuthentication`: `true`
- `requireHardwareBacked`: `true` (from `pciDss` / `psd2Sca`)
- `requireUnlockedDevice`: `true` (from `pciDss`)
- `requireBiometricEnrollmentBinding`: `true`
- `forbidDeviceCredentialsFallback`: `true` (from `psd2Sca`)
- `forbidLegacyRsaPkcs1`: `true`
- `forbidPiiInMetadata`: `true` (from `gdpr` / `pciDss`)
- `requireExplicitConsent`: `true` (from `gdpr`)
- `preferHardwareKeyTypes`: `true`

---

## 4. Isolate defaults, clients and consent

A new [Dart isolate](https://docs.flutter.dev/perf/isolates#limitations-of-isolates)
starts unrestricted. Its default config, audit sink and in-memory grants are
independent. Route plugin work through one configured isolate or initialize
**each** worker before its first call. In a spawned Flutter worker, pass the
root isolate's `RootIsolateToken.instance!` and register the messenger first.
Supply a verifier and sink that work in that isolate.

```dart
import 'package:biometric_signature/biometric_signature.dart';
import 'package:flutter/services.dart';

void initCompliance(String code, String subjectId, ConsentVerifier verify,
    ComplianceAuditSink audit) {
  BiometricSignature.initialize(
    ComplianceConfig.forRegionCode(
      code,
      consentScope: ConsentScope(
        purpose: 'payments',
        consentVersion: 'v2',
        pseudonymousSubjectId: subjectId,
      ),
      additionalFrameworks: const {ComplianceFramework.pciDss},
      policyOverrides: CompliancePolicy(forbidImmutableStringDecrypt: true),
      consentVerifier: verify,
      auditSink: audit,
    ),
  );
}

void initWorker(RootIsolateToken token, String code, String subjectId,
    ConsentVerifier verify, ComplianceAuditSink audit) {
  BackgroundIsolateBinaryMessenger.ensureInitialized(token);
  initCompliance(code, subjectId, verify, audit);
}
```

`BiometricSignature()` reads the current default on each call. Use
`BiometricSignature(complianceConfig: config)` for a client bound to a specific
account or purpose. Retire those clients when the account changes. In tests,
`BiometricSignature.resetCompliance()` clears local grants and restores the
unrestricted default.

### Choosing and withdrawing a grant

- The default `ConsentScope.authentication` uses purpose `auth`, an unscoped
  subject and no version pin. For multiple accounts use opaque subject IDs.
  Pin the notice version whenever a new notice requires fresh consent.
- With a `consentVerifier`, the plugin consults **only** that callback. Check
  `request.operation` and `request.frameworks` as needed, including subdivision
  rules. Return a current record with an explicit matching region, purpose,
  subject and required version. Exceptions, null and mismatches fail closed
  with `invalidInput` and one `consentRequired` event, without exception text.
- Without a verifier, call `recordConsent` only after an informed choice.
  An omitted region binds to the current isolate's default at recording time.
  For a client with its own configuration, call
  `recordConsent(record, config: config)` with that same configuration. The
  audit event then reaches the client's sink, and an omitted region binds to the
  client's region.
  The newest record for a region, purpose and subject replaces the previous
  notice. Grants expire at `expiresAt` and disappear when the isolate exits.
  `activeConsent` without a purpose is for display only.
- Persist withdrawal in the authoritative store, then notify each live isolate.
  Call `BiometricSignature.revokeConsent(region: region, purpose: 'payments',
  pseudonymousSubjectId: subjectId)` there. Omitted filters match all values.
  Pass `config: config` as well for a client with its own configuration, so the
  event reaches its audit sink. It does not narrow which grants are withdrawn.
  Every other configuration that recorded a withdrawn grant gets the event too,
  and a call without filters always reaches the isolate default. Reuse one
  configuration object per client. If you rebuild it with a new sink, the sink
  that heard the grant is notified as well.
  Withdrawal invalidates pending checks. It cannot cancel an operation already
  dispatched to the OS. A verifier must also reject subsequent requests.
  See the [GDPR integration](GDPR_COMPLIANCE.md#6-hardened-gdpr-integration-guide)
  for the difference between removing one alias and resetting every account.

---

## 5. Custom `CompliancePolicy` Extensibility Guide

Build a custom policy when your organization operates under an internal security standard, a stricter national interpretation, or a region not yet listed as a dedicated enum value:

```dart
final customPolicy = CompliancePolicy.forRegion(ComplianceRegion.singapore)
    .merge(CompliancePolicy.forFramework(ComplianceFramework.pciDss))
    .copyWith(
      forbidDeviceCredentialsFallback: true,
      forbidImmutableStringDecrypt: true,
      maxKeyRetentionAdvisory: const Duration(days: 180),
    );

BiometricSignature.initialize(
  ComplianceConfig.custom(
    region: ComplianceRegion.singapore,
    policy: customPolicy,
    consentVerifier: (request) async {
      // Match the request scope and region, then check operation and frameworks.
      return loadValidConsentFromStore(request);
    },
    auditSink: (event) {
      // Exceptions inside auditSink are caught and ignored by the plugin.
      recordEvent(event.toJson());
    },
  ),
);
```

### Runtime Enforcement Behavior

When the active configuration is not on the `unrestricted` fast path (`region == unrestricted && policy == unrestricted && auditSink == null`):

1. **Defaults applied non-mutatingly:** Omitted (`null`) fields on `CreateKeysConfig`, `CreateSignatureConfig`, `DecryptConfig`, and `SimplePromptConfig` are populated on a **new copy** according to the active policy. Caller-owned config instances are never mutated.
2. **Explicit downgrades fail closed:** Passing `false` for a required flag (e.g., `requireHardwareBacked: false` under `pciDss`), `true` for a forbidden flag (e.g., `useDeviceCredentials: true` under `psd2Sca`, `allowLegacyRsaPkcs1: true` under any privacy/security preset), or calling `decrypt()` when `forbidImmutableStringDecrypt: true` returns `BiometricError.invalidInput` before prompting and emits `ComplianceAuditOutcome.policyBlocked` with the matching `policyRule`.
3. **Metadata screening** covers common internationalized email addresses and bounded, Luhn-valid 13–19 ASCII digit card patterns in aliases and prompts, including a card followed by a separate quantity. These heuristics can miss obfuscated data and flag innocent numbers. Keep personal data out of all metadata. Subject IDs are also screened when created.
4. **Consent** follows the matching rules in section 4. The plugin snapshots request options, lists and byte buffers before asynchronous verification.
5. **Preflight** reports proposed settings in `resolvedConfig`. Check `getKeyInfo` for stored properties. A missing property is unknown.
6. **Zero-PII audit events:** Every gated operation plus `deleteKeys`, `deleteAllKeys`, `eraseKeyData`, `eraseAllData`, `exportInventory`, `recordConsent`, and `revokeConsent` emits a `ComplianceAuditEvent` containing `timestampUtc`, `operation`, `region`, `frameworks`, `outcome`, optional `errorCode`, optional `aliasScope` (`'default'` or `'named'`), optional `policyRule`, and optional `securityLevel`. Events go to the sink of the client's configuration. The static `recordConsent` and `revokeConsent` calls use the isolate default unless you pass `config`. A withdrawal, including the one made by `eraseAllUserData`, also reaches every other configuration that recorded a withdrawn grant.

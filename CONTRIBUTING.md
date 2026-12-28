# Contributing to Biometric Signature

We love your input! We want to make contributing to this project as easy and transparent as possible, whether it's:

- Reporting a bug
- Discussing the current state of the code
- Submitting a fix
- Proposing new features

## We Develop with Github

We use github to host code, to track issues and feature requests, and to accept pull requests.

## Report bugs using Github's [issue tracker](https://github.com/chamodanethra/biometric_signature/issues)

We use GitHub issues to track public bugs. Report a bug by [opening a new issue](https://github.com/chamodanethra/biometric_signature/issues/new); it's that easy!

> **Security vulnerabilities:** Do **not** open a public GitHub issue for
> security bugs. Follow the private disclosure instructions in
> [SECURITY.md](SECURITY.md).

## Write bug reports with detail, background, and sample code

**Great Bug Reports** tend to have:

- A quick summary and/or background
- Steps to reproduce
  - Be specific!
  - Give sample code if you can.
- What you expected would happen
- What actually happened
- Notes (possibly including why you think this might be happening, or stuff you tried that didn't work)

## Maintaining the X-Wing preview

The [repository maintainer](https://github.com/chamodanethra) is the contact for
the portable provider. For each proposed release, record who reviewed upstream
changes and who will handle security fixes. Keep X-Wing in preview until an owner
has accepted that responsibility, an independent review covers the integration,
and the device checks below have results. Passing vectors alone cannot establish
side-channel resistance or complete memory erasure.

1. Check [mlkem-native releases](https://github.com/pq-code-package/mlkem-native/releases)
   and security advisories. Review the pinned tag, full commit, license and upstream
   diff. Update only through `tool/vendor_mlkem_native.sh <tag> <commit>`. Keep the
   generated source, provenance, manifest and macOS links together in one commit.
2. Run `bash tool/check_mlkem_native.sh` and the [post-quantum workflow](.github/workflows/pqc.yml).
   On macOS 26+ with Xcode 26+, `bash tool/check_xwing_apple.sh` exercises the
   plugin's actual engines and both directions of provider compatibility using
   recorded vectors. The workflow compiles the README senders against both
   supported Bouncy Castle versions. Verify the published file set with
   `dart pub publish --dry-run`.
3. Review the custom X25519 adaptation, X-Wing combiner, HPKE schedule, JNI and
   Swift boundaries, error handling and secret lifetimes separately from upstream
   ML-KEM. Record any new draft revision or incompatible wire or storage format
   in the changelog with its migration and rollback plan.

### Device checks before promotion

Use disposable test devices and the example app with test data. Record the OS,
device, SDK, provider, plugin commit, tests run and skips. Never attach private
keys, seeds, PINs or sensitive payloads to an issue.

* From `example/`, run `flutter test integration_test/xwing_decryption_test.dart
  -d <device> --dart-define=EXPECT_XWING=true --dart-define=BIOMETRIC=true`.
  Repeat with `--dart-define=DEVICE_CREDENTIAL=true`. Check cancellation, lockout,
  enrollment changes, effective policy and the number of prompts. Exercise Android
  biometric-only keys on API 23 and 24–29, credentials on API 30+, and an Android
  device reporting ML-DSA support. Test both Apple providers on supported OS versions.
* Run `integration_test/apple_key_lifecycle_test.dart` with `BIOMETRIC=true` on
  iOS and an entitled, signed Mac. Set `ISOLATED_KEYCHAIN=true` only in a fresh
  example environment. The bulk test deletes every plugin alias in that environment.
* Run [the Apple rollback test](example/integration_test/apple_metadata_rollback_test.dart)
  on a disposable simulator. Keep the Keychain across the dev.3, 14.0.0 and
  dev.3 installs. Repeat with `NAMED_DEFAULT=true` to cover both alias names.
* Run the [legacy alias upgrade test](example/integration_test/legacy_alias_upgrade_test.dart)
  on Android and Apple. Prepare keys on 14.2.0, then upgrade in place to
  verify signing, decryption and deletion under the original names.
* On iOS hardware, create an ECDSA key with 12.1.0 and device credentials
  disabled. Upgrade in place and sign with it. A missing authentication policy
  should yield `requiresAuthentication: null` and `authenticationType: unknown`
  even if the system prompted for Face ID.
* Use [the X-Wing upgrade test](example/integration_test/xwing_upgrade_test.dart)
  with the same application identifier and signing identity. Prepare on dev.2,
  update in place and open twice. On Android, also install a build without the
  provider between those steps and run `XWING_UPGRADE_STAGE=disabled` with the
  original payload. Restore the provider for the open stage. Test a
  portable-to-CryptoKit OS upgrade as well.
* Interrupt replacement between storage writes and retry cleanup. Check that a
  partial pair cannot sign, publish a recipient key or decrypt classically. Verify
  the old key still works when preparation fails. Rotate durable data under a
  fresh alias and test decryption before retiring its predecessor.

## License

By contributing, you agree that your contributions will be licensed under its MIT License.

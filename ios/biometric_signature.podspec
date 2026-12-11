#
# To learn more about a Podspec see http://guides.cocoapods.org/syntax/podspec.html.
# Run `pod lib lint biometric_signature.podspec` to validate before publishing.
#
Pod::Spec.new do |s|
  s.name             = 'biometric_signature'
  s.version          = '14.1.0-dev.2'
  s.summary          = 'Hardware-backed biometric signatures for Flutter.'
  s.description      = <<-DESC
Create cryptographic signatures using Secure Enclave, StrongBox, and Windows Hello.
                       DESC
  s.homepage         = 'https://github.com/chamodanethra/biometric_signature'
  s.license          = { :type => 'MIT', :file => '../LICENSE' }
  s.author           = { 'Chamoda Nethra' => 'chamodananayakkara@gmail.com' }
  s.source           = { :git => 'https://github.com/chamodanethra/biometric_signature.git', :tag => s.version.to_s }
  # The Swift sources, and the one C file with its header that builds X-Wing
  # for post-quantum decryption keys. That file includes the vendored
  # mlkem-native sources and the X25519 code, which are therefore kept
  # (preserve_paths) but not compiled on their own.
  s.source_files = [
    'biometric_signature/Sources/biometric_signature/**/*.swift',
    'biometric_signature/Sources/biometric_signature_xwing/bsig_xwing.c',
    'biometric_signature/Sources/biometric_signature_xwing/include/bsig_xwing.h'
  ]
  s.public_header_files = 'biometric_signature/Sources/biometric_signature_xwing/include/bsig_xwing.h'
  s.preserve_paths = [
    'biometric_signature/Sources/biometric_signature_xwing/mlkem_native/**/*',
    'biometric_signature/Sources/biometric_signature_xwing/tweetnacl/**/*'
  ]
  s.dependency 'Flutter'
  s.platform = :ios, '13.0'

  # Flutter.framework does not contain a i386 slice.
  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
    'EXCLUDED_ARCHS[sdk=iphonesimulator*]' => 'i386',
    # mlkem-native's sources include their configuration by bare file name.
    'HEADER_SEARCH_PATHS' => '$(inherited) "${PODS_TARGET_SRCROOT}/biometric_signature/Sources/biometric_signature_xwing/mlkem_native"'
  }
  s.swift_version = '5.0'

  # If your plugin requires a privacy manifest, for example if it uses any
  # required reason APIs, update the PrivacyInfo.xcprivacy file to describe your
  # plugin's privacy impact, and then uncomment this line. For more information,
  # see https://developer.apple.com/documentation/bundleresources/privacy_manifest_files
  s.resource_bundles = {'flutter_plugin_privacy' => ['biometric_signature/Sources/biometric_signature/PrivacyInfo.xcprivacy']}
end

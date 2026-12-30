#
# To learn more about a Podspec see http://guides.cocoapods.org/syntax/podspec.html.
# Run `pod lib lint biometric_signature.podspec` to validate before publishing.
#
Pod::Spec.new do |s|
  s.name             = 'biometric_signature'
  s.version          = '14.4.0'
  s.summary          = 'Hardware-backed biometric signatures for Flutter.'
  s.description      = <<-DESC
Create cryptographic signatures using Secure Enclave, StrongBox, and Windows Hello.
                       DESC
  s.homepage         = 'https://github.com/chamodanethra/biometric_signature'
  s.license          = { :type => 'MIT', :file => '../LICENSE' }
  s.author           = { 'Chamoda Nethra' => 'chamodananayakkara@gmail.com' }
  s.source           = { :git => 'https://github.com/chamodanethra/biometric_signature.git', :tag => "#{s.name}-v#{s.version}" }
  # Set in the app's Podfile before installing pods. CryptoKit needs no C target.
  portable = ENV['BIOMETRIC_SIGNATURE_XWING'] == 'true'
  sources = ['biometric_signature/Sources/biometric_signature/**/*.swift']
  if portable
    core = 'biometric_signature/Sources/biometric_signature_xwing'
    sources += ["#{core}/bsig_xwing.c", "#{core}/include/bsig_xwing.h"]
    s.public_header_files = "#{core}/include/bsig_xwing.h"
    s.preserve_paths = ["#{core}/mlkem_native/**/*", "#{core}/tweetnacl/**/*"]
  end
  s.source_files = sources

  s.dependency 'Flutter'
  s.platform = :ios, '13.0'

  # Flutter.framework does not contain a i386 slice.
  settings = {
    'DEFINES_MODULE' => 'YES',
    'EXCLUDED_ARCHS[sdk=iphonesimulator*]' => 'i386',
  }
  if portable
    settings['SWIFT_ACTIVE_COMPILATION_CONDITIONS'] = '$(inherited) BSIG_XWING_PORTABLE'
    settings['HEADER_SEARCH_PATHS'] = %($(inherited) "${PODS_TARGET_SRCROOT}/#{core}/mlkem_native")
    settings['OTHER_CFLAGS'] = '$(inherited) -fstack-protector-strong'
    settings['OTHER_CFLAGS[config=Release]'] = '$(inherited) -fstack-protector-strong -D_FORTIFY_SOURCE=2'
  end
  s.pod_target_xcconfig = settings
  s.swift_version = '5.0'

  # If your plugin requires a privacy manifest, for example if it uses any
  # required reason APIs, update the PrivacyInfo.xcprivacy file to describe your
  # plugin's privacy impact, and then uncomment this line. For more information,
  # see https://developer.apple.com/documentation/bundleresources/privacy_manifest_files
  s.resource_bundles = {'biometric_signature_privacy' => ['biometric_signature/Sources/biometric_signature/PrivacyInfo.xcprivacy']}
end

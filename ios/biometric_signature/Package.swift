// swift-tools-version: 5.9
// The swift-tools-version declares the minimum version of Swift required to build this package.

import PackageDescription

let package = Package(
    name: "biometric_signature",
    platforms: [
        .iOS("13.0")
    ],
    products: [
        .library(name: "biometric-signature", targets: ["biometric_signature"])
    ],
    dependencies: [],
    targets: [
        .target(
            name: "biometric_signature",
            dependencies: ["biometric_signature_xwing"],
            resources: [
                .process("PrivacyInfo.xcprivacy"),

                // If you have other resources that need to be bundled with your plugin, refer to
                // the following instructions to add them:
                // https://developer.apple.com/documentation/xcode/bundling-resources-with-a-swift-package
            ]
        ),
        // X-Wing for post-quantum decryption keys (DecryptionAlgorithm.xWing)
        // where CryptoKit has none. One file, bsig_xwing.c, is compiled: it
        // includes the vendored mlkem-native sources and the X25519 code,
        // which is why their directories are excluded here and mlkem-native's
        // is put on the header search path instead.
        .target(
            name: "biometric_signature_xwing",
            exclude: ["mlkem_native", "tweetnacl"],
            publicHeadersPath: "include",
            cSettings: [
                .headerSearchPath("mlkem_native")
            ]
        )
    ]
)

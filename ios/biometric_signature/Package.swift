// swift-tools-version: 5.9
import PackageDescription

// Keep the portable C target out of the default product's dependency graph.
// This switch is evaluated during package resolution, before Swift compilation.
let portable = Context.environment["BIOMETRIC_SIGNATURE_XWING"] == "true"

let package = Package(
    name: "biometric_signature",
    platforms: [.iOS("13.0")],
    products: [
        .library(name: "biometric-signature", targets: ["biometric_signature"])
    ],
    targets: [
        .target(
            name: "biometric_signature",
            dependencies: portable ? ["biometric_signature_xwing"] : [],
            resources: [.process("PrivacyInfo.xcprivacy")],
            swiftSettings: portable ? [.define("BSIG_XWING_PORTABLE")] : []
        ),
        .testTarget(name: "biometric_signatureTests", dependencies: ["biometric_signature"])
    ]
)

if portable {
    // bsig_xwing.c includes all its dependencies in one translation unit.
    package.targets.append(.target(
        name: "biometric_signature_xwing",
        exclude: ["mlkem_native", "tweetnacl"],
        publicHeadersPath: "include",
        cSettings: [
            .headerSearchPath("mlkem_native"),
            .define("_FORTIFY_SOURCE", to: "2", .when(configuration: .release))
        ]
    ))
}

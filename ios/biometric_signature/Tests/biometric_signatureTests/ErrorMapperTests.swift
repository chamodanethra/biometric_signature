import LocalAuthentication
import Security
import XCTest
@testable import biometric_signature

final class ErrorMapperTests: XCTestCase {
    typealias Buttons = BiometricSignaturePlugin.PromptButtons

    func testStoredKeyChecksRejectSilentLegacyAndSoftwareKeys() {
        let requirements = KeyUseRequirements(authentication: true, hardware: true,
                                              unlocked: true, enrollment: true, biometricOnly: true)
        let valid = KeyInfo(exists: true, securityLevel: .secureEnclave, requiresAuthentication: true,
                            invalidatedByBiometricEnrollment: true, allowsDeviceCredentials: false,
                            unlockedDeviceRequired: true)
        let check = BiometricSignaturePlugin.checkStoredKey
        XCTAssertNil(check(valid, requirements))
        XCTAssertEqual(check(KeyInfo(exists: false), requirements), .keyNotFound)
        XCTAssertEqual(check(KeyInfo(exists: true), requirements), .notSupported)
        var key = valid
        key.requiresAuthentication = false
        XCTAssertEqual(check(key, requirements), .notSupported)
        key = valid
        key.securityLevel = .software
        XCTAssertEqual(check(key, requirements), .notSupported)
        key = valid
        key.invalidatedByBiometricEnrollment = nil
        XCTAssertEqual(check(key, requirements), .notSupported)
        key = valid
        key.allowsDeviceCredentials = true
        XCTAssertEqual(check(key, requirements), .notSupported)
        key = valid
        key.unlockedDeviceRequired = nil
        XCTAssertEqual(check(key, requirements), .notSupported)
    }

    /// A context that answers the way a device in a given state would.
    private final class StubContext: LAContext {
        var failure: LAError.Code?
        var state: Data?

        override func canEvaluatePolicy(_ policy: LAPolicy, error: NSErrorPointer) -> Bool {
            guard let failure = failure else { return true }
            error?.pointee = NSError(domain: LAErrorDomain, code: failure.rawValue)
            return false
        }
        override var evaluatedPolicyDomainState: Data? { state }
    }

    // createKeys reads the enrollment before it deletes the previous key and
    // returns this code if it can't, so the caller learns the actual cause.
    func testUnreadableEnrollmentReportsItsCause() {
        let plugin = BiometricSignaturePlugin()
        let context = StubContext()
        for (failure, code) in [(LAError.biometryLockout, BiometricError.lockedOut),
                                (.biometryNotEnrolled, .notEnrolled),
                                (.biometryNotAvailable, .notAvailable),
                                (.passcodeNotSet, .passcodeNotSet)] {
            context.failure = failure
            guard case .failure(let error) = DomainState.current(context: context) else {
                return XCTFail("\(code) reported an enrollment")
            }
            XCTAssertEqual(plugin.mapLAError(error), code)
        }

        // The policy can be evaluated, but there is no state to save.
        context.failure = nil
        guard case .failure(let error) = DomainState.current(context: context) else {
            return XCTFail("Reported a missing enrollment state")
        }
        XCTAssertEqual(plugin.mapLAError(error), .notAvailable)

        context.state = Data([1, 2, 3])
        XCTAssertEqual(try? DomainState.current(context: context).get(), Data([1, 2, 3]))
    }

    func testMissingSnapshotIsNeverReportedAsSaved() {
        XCTAssertFalse(DomainState.save(nil, for: "test"))
    }

    func testHexPayloadRequiresPairsOfAsciiDigits() {
        XCTAssertEqual(BiometricSignaturePlugin.parseHex("00aBFf19"), Data([0, 0xAB, 0xFF, 0x19]))
        for malformed in ["", "A", "aBc", "+1", "-0", "0x", "１F", " 1", "01 2"] {
            XCTAssertNil(BiometricSignaturePlugin.parseHex(malformed), malformed)
        }
    }

    func testFallbackTitleRespectsCredentialPolicy() {
        let withCredentials = LAContext()
        withCredentials.localizedFallbackTitle = ""
        Buttons(cancel: "Close", fallback: "Other", allowDeviceCredentials: true).apply(to: withCredentials)
        XCTAssertEqual(withCredentials.localizedFallbackTitle, "")
        XCTAssertEqual(withCredentials.localizedCancelTitle, "Close")

        let biometricOnly = LAContext()
        biometricOnly.localizedFallbackTitle = ""
        Buttons(cancel: "Close", fallback: "Other", allowDeviceCredentials: false).apply(to: biometricOnly)
        XCTAssertEqual(biometricOnly.localizedFallbackTitle, "Other")
        XCTAssertEqual(biometricOnly.localizedCancelTitle, "Close")
    }

    func testPromptDismissalAndFallback() {
        let plugin = BiometricSignaturePlugin()
        let cancel = NSError(domain: LAErrorDomain, code: LAError.userCancel.rawValue)
        let fallback = NSError(domain: LAErrorDomain, code: LAError.userFallback.rawValue)
        XCTAssertEqual(plugin.mapLAError(cancel), .userCanceled)
        XCTAssertEqual(plugin.mapLAError(fallback), .userFallback)

        let wrapped = NSError(domain: NSOSStatusErrorDomain, code: Int(errSecUserCanceled),
                              userInfo: [NSUnderlyingErrorKey: fallback])
        XCTAssertEqual(plugin.classifyKeyError(wrapped), .userFallback)
    }

    func testSystemFallbackWithoutLabelStaysCanceled() {
        for unrequested in [
            Buttons(cancel: nil, fallback: nil, allowDeviceCredentials: false),
            Buttons(cancel: "Close", fallback: "  ", allowDeviceCredentials: false),
        ] {
            XCTAssertFalse(unrequested.offersFallback)
            XCTAssertEqual(unrequested.outcome(.userFallback), .userCanceled)
            XCTAssertEqual(unrequested.outcome(.lockedOut), .lockedOut)
        }
        let offered = Buttons(cancel: nil, fallback: "Other", allowDeviceCredentials: false)
        XCTAssertTrue(offered.offersFallback)
        XCTAssertEqual(offered.outcome(.userFallback), .userFallback)
    }

    func testFallbackLabelIgnoredWithDeviceCredentials() {
        let buttons = Buttons(cancel: nil, fallback: "Other", allowDeviceCredentials: true)
        XCTAssertFalse(buttons.offersFallback)
        XCTAssertEqual(buttons.outcome(.userFallback), .userCanceled)

        let context = LAContext()
        context.localizedFallbackTitle = ""
        buttons.apply(to: context)
        XCTAssertEqual(context.localizedFallbackTitle, "")
    }

    func testOnlyKnownBiometricKeysOfferFallback() {
        let buttons = Buttons(cancel: "Close", fallback: "Other", allowDeviceCredentials: false)
        XCTAssertTrue(buttons.forKey(usesDeviceCredentials: false).offersFallback)
        for policy: Bool? in [true, nil] {
            let restricted = buttons.forKey(usesDeviceCredentials: policy)
            XCTAssertFalse(restricted.offersFallback)
            XCTAssertEqual(restricted.outcome(.userFallback), .userCanceled)
            XCTAssertEqual(restricted.cancel, "Close")
        }
    }

    func testPromptFailuresKeepSpecificCodes() {
        let plugin = BiometricSignaturePlugin()
        let buttons = Buttons(cancel: nil, fallback: nil, allowDeviceCredentials: false)
        for (error, code) in [(LAError.biometryLockout, BiometricError.lockedOut),
                              (.biometryNotEnrolled, .notEnrolled), (.passcodeNotSet, .passcodeNotSet)] {
            let failure = NSError(domain: LAErrorDomain, code: error.rawValue)
            XCTAssertEqual(buttons.outcome(plugin.mapLAError(failure)), code)
        }
    }

    func testMissingBiometricAccessoryIsNotAvailable() {
        let plugin = BiometricSignaturePlugin()
        for code in [kLAErrorBiometryNotPaired, kLAErrorBiometryDisconnected] {
            XCTAssertEqual(plugin.mapLAError(NSError(domain: LAErrorDomain, code: Int(code))), .notAvailable)
        }
    }

    // evaluatePolicy raises an Objective-C exception for an empty reason,
    // which Swift can't catch.
    func testBlankPromptMessageUsesDefault() {
        for blank: String? in [nil, "", " \n"] {
            XCTAssertEqual(BiometricSignaturePlugin.promptReason(blank), "Authenticate")
            XCTAssertEqual(BiometricSignaturePlugin.promptReason(blank, default: "Create a key"), "Create a key")
        }
        XCTAssertEqual(BiometricSignaturePlugin.promptReason("Approve", default: "Create a key"), "Approve")
    }

    func testPasscodeButtonIsHiddenOnlyWhereThePasscodeIsNotAllowed() {
        func title(fallback: String?, allowDeviceCredentials: Bool) -> String? {
            let buttons = Buttons(cancel: nil, fallback: fallback, allowDeviceCredentials: allowDeviceCredentials)
            return BiometricSignaturePlugin
                .promptContext(buttons: buttons, allowDeviceCredentials: allowDeviceCredentials)
                .localizedFallbackTitle
        }
        // Nil keeps the system's own button, which opens the passcode screen.
        XCTAssertNil(title(fallback: nil, allowDeviceCredentials: true))
        XCTAssertNil(title(fallback: "Other", allowDeviceCredentials: true))
        XCTAssertEqual(title(fallback: nil, allowDeviceCredentials: false), "")
        XCTAssertEqual(title(fallback: "Other", allowDeviceCredentials: false), "Other")
    }

    func testRequireHardwareBackedSkipsSoftwareRsa() {
        let allSupported: (KeyType) -> Bool = { $0 != .ecdsaP384 }
        // Without requireHardwareBacked, first supported type wins (rsa2048).
        XCTAssertEqual(
            BiometricSignaturePlugin.selectKey(
                keyTypes: [.rsa2048, .ecdsaP256],
                decryptionAlgorithms: [],
                requireHardwareBacked: false,
                isKeyTypeSupported: allSupported
            )?.keyType,
            .rsa2048
        )
        // With requireHardwareBacked, software RSA types are skipped.
        XCTAssertEqual(
            BiometricSignaturePlugin.selectKey(
                keyTypes: [.rsa2048, .rsa3072, .ecdsaP256],
                decryptionAlgorithms: [.classical],
                requireHardwareBacked: true,
                isKeyTypeSupported: allSupported
            )?.keyType,
            .ecdsaP256
        )
        // Only software RSA requested -> nil (fails closed with notSupported).
        XCTAssertNil(
            BiometricSignaturePlugin.selectKey(
                keyTypes: [.rsa2048, .rsa3072],
                decryptionAlgorithms: [],
                requireHardwareBacked: true,
                isKeyTypeSupported: allSupported
            )
        )
        XCTAssertTrue(
            BiometricSignaturePlugin.unsupportedRequestMessage(
                keyTypes: [.rsa2048],
                decryptionAlgorithms: [],
                requireHardwareBacked: true
            ).contains("hardware-backed")
        )
    }
}

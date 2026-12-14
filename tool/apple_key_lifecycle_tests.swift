// Build with AppleKeyLifecycle.swift. The reads below are synthetic and
// never call a Keychain API. Run the integration tests separately on Apple.
import Foundation
import Security

@main
struct AppleKeyLifecycleTests {
    private static func checkReadsAndMigration() throws {
        let failure = AppleKeychain.Failure(status: errSecNotAvailable)
        for probing in [true, false] {
            precondition((try? AppleKeychain.found(errSecSuccess, probing: probing)) == true)
            precondition((try? AppleKeychain.found(errSecItemNotFound, probing: probing)) == false)
            precondition((try? AppleKeychain.found(errSecNotAvailable, probing: probing)) == nil)
        }
        // Locked items exist. Reading their records must still throw.
        precondition((try? AppleKeychain.found(errSecInteractionNotAllowed, probing: true)) == true)
        precondition((try? AppleKeychain.found(errSecInteractionNotAllowed)) == nil)

        for failingAlias: String? in [nil, "default"] {
            let owner = try? LegacyMetadataOwner { alias in
                if failingAlias == alias { throw failure }
                return true
            }
            precondition(owner == nil)
        }
        for alias: String? in [nil, "default"] {
            let owner = try LegacyMetadataOwner { $0 == alias }
            precondition(owner == (alias == nil ? .unnamed : .named))
            // The rollback record describes the newer key. A failed update
            // or interrupted deletion must leave it available for retry.
            var old: Data? = Data([1])
            var separated = Data([0])
            for step in 0..<3 {
                do {
                    try owner.separate(move: { errSecDuplicateItem }, refresh: {
                        if step == 0 { throw failure }
                        separated = old!
                    }, removeOld: {
                        if step == 1 { throw failure }
                        old = nil
                    })
                    precondition(step == 2)
                } catch {
                    precondition(step < 2 && old == Data([1]))
                }
                precondition(separated == Data([step == 0 ? 0 : 1]))
            }
            precondition(old == nil)
            try owner.separate(move: { errSecSuccess }, refresh: { fatalError() }, removeOld: { fatalError() })
            do {
                try owner.separate(move: { errSecNotAvailable }, refresh: { fatalError() }, removeOld: { fatalError() })
                fatalError("A failed move must abort migration")
            } catch let error as AppleKeychain.Failure {
                precondition(error.status == errSecNotAvailable)
            }
        }

        let both = try LegacyMetadataOwner { _ in true }
        let neither = try LegacyMetadataOwner { _ in false }
        precondition(both == .ambiguous && neither == .neither)
        var removed = 0
        try both.separate(move: { errSecDuplicateItem }, refresh: { fatalError() }, removeOld: { removed += 1 })
        try neither.separate(move: { fatalError() }, refresh: { fatalError() }, removeOld: { removed += 1 })
        precondition(removed == 2)
    }

    private static func checkPolicy() throws {
        let failure = AppleKeychain.Failure(status: errSecNotAvailable)
        // A v2.x key has no newer records. Either marker, a quarantine
        // marker, or a failed lookup must keep the OAEP-only restriction.
        for index in 0..<3 {
            for unreadable in [false, true] {
                func marker(_ i: Int) throws -> Bool {
                    if i == index && unreadable { throw failure }
                    return i == index
                }
                precondition(!AppleKeyPolicy.mayHoldPkcs1Ciphertext(
                    hasPadding: { try marker(0) }, hasCredentials: { try marker(1) },
                    ambiguous: { try marker(2) }))
            }
        }
        precondition(AppleKeyPolicy.mayHoldPkcs1Ciphertext(
            hasPadding: { false }, hasCredentials: { false }, ambiguous: { false }))
        // Pre-11.1.0 and v2.x-migrated keys may have nil or true for requiresAuthentication,
        // provided the wrapped key still requires a device passcode.
        precondition(AppleKeyPolicy.mayHoldPkcs1Ciphertext(
            hasPadding: { false }, hasCredentials: { false }, ambiguous: { false },
            requiresAuthentication: { true }, wrappedRequiresPasscode: { true }))
        precondition(AppleKeyPolicy.mayHoldPkcs1Ciphertext(
            hasPadding: { false }, hasCredentials: { false }, ambiguous: { false },
            requiresAuthentication: { nil }, wrappedRequiresPasscode: { true }))
        // Non-interactive keys, AfterFirstUnlock wrapped keys, or unreadable checks fail closed.
        precondition(!AppleKeyPolicy.mayHoldPkcs1Ciphertext(
            hasPadding: { false }, hasCredentials: { false }, ambiguous: { false },
            requiresAuthentication: { false }, wrappedRequiresPasscode: { true }))
        precondition(!AppleKeyPolicy.mayHoldPkcs1Ciphertext(
            hasPadding: { false }, hasCredentials: { false }, ambiguous: { false },
            requiresAuthentication: { true }, wrappedRequiresPasscode: { false }))
        precondition(!AppleKeyPolicy.mayHoldPkcs1Ciphertext(
            hasPadding: { false }, hasCredentials: { false }, ambiguous: { false },
            requiresAuthentication: { nil }, wrappedRequiresPasscode: { false }))
        precondition(!AppleKeyPolicy.mayHoldPkcs1Ciphertext(
            hasPadding: { false }, hasCredentials: { false }, ambiguous: { false },
            requiresAuthentication: { throw failure }, wrappedRequiresPasscode: { true }))
        precondition(!AppleKeyPolicy.mayHoldPkcs1Ciphertext(
            hasPadding: { false }, hasCredentials: { false }, ambiguous: { false },
            requiresAuthentication: { true }, wrappedRequiresPasscode: { throw failure }))

        // A missing or malformed flag must never be taken as evidence
        // that the key performed an interactive authentication.
        let absent = try AppleKeyPolicy.flag(nil)
        precondition(absent == nil)
        for value: UInt8 in [0, 1] {
            let required = try AppleKeyPolicy.flag(Data([value]))
            precondition(required == (value == 1))
        }
        for invalid in [Data(), Data([2]), Data([0, 1])] {
            do {
                _ = try AppleKeyPolicy.flag(invalid)
                preconditionFailure("Malformed policy flag accepted")
            } catch let failure as AppleKeychain.Failure {
                precondition(failure.status == errSecDecode)
            }
        }
    }

    static func main() throws {
        try checkReadsAndMigration()
        try checkPolicy()
        let key = Data(repeating: 3, count: 1216)
        let signer = Data([4, 5, 6])
        let binding = XWingBindingStore.binding(alias: nil, signer: signer, publicKey: key)
        let upgraded = XWingBindingStore.binding(alias: nil, signer: signer, publicKey: key, legacy: true)
        let record: (Data, Data?) = (key, binding)
        let legacy: (Data, Data?) = (key, nil)

        func inspect(
            _ publicRecord: (Data, Data?)?,
            _ marker: Data?,
            seed: Bool = true,
            identity: Data? = signer,
            entitled: Bool = true
        ) -> XWingState {
            XWingState.inspect(
                alias: nil, readPublic: { publicRecord }, hasEntitlement: entitled,
                readBinding: { precondition(entitled); return marker },
                hasSeed: { precondition(entitled); return seed },
                signer: { identity })
        }

        precondition(inspect(nil, nil, seed: false) == .absent)
        precondition(inspect(nil, nil, seed: false, entitled: false) == .absent)
        precondition(inspect(record, binding, entitled: false) == .unavailable)
        precondition(inspect(legacy, nil) == .ready(key, upgrade: upgraded))
        precondition(inspect(legacy, upgraded) == .ready(key, upgrade: nil))
        precondition(inspect(record, binding) == .ready(key, upgrade: nil))
        precondition(binding != XWingBindingStore.binding(alias: "default", signer: signer, publicKey: key))

        for damaged in [
            inspect(nil, nil),                         // dev seed alone
            inspect(legacy, nil, seed: false),         // dev public key alone
            inspect(legacy, nil, identity: nil),       // dev signer gone
            inspect(nil, Data([0]), seed: false),      // interrupted before signer
            inspect(record, Data([0])),                // interrupted before commit
            inspect(nil, binding, seed: false),        // both halves missing
            inspect(nil, binding),                     // public key missing
            inspect(record, binding, seed: false),
            inspect(legacy, upgraded, identity: Data([0])),
            inspect(record, upgraded),
            inspect(record, nil),                      // independent binding missing
            inspect(legacy, binding),                  // public binding missing
            inspect(record, binding, identity: nil),
            inspect(record, binding, identity: Data([0])),
            inspect((Data(repeating: 5, count: 1216), binding), binding)
        ] {
            precondition(damaged == .incomplete && damaged.hasRecords)
        }

        for status in [errSecDecode, errSecInteractionNotAllowed, errSecNotAvailable] {
            let failure = AppleKeychain.Failure(status: status)
            let expected: XWingState = status == errSecDecode ? .incomplete : .unavailable
            for index in 0..<4 {
                let result = XWingState.inspect(
                    alias: nil, readPublic: { if index == 0 { throw failure }; return record },
                    hasEntitlement: true,
                    readBinding: { if index == 1 { throw failure }; return binding },
                    hasSeed: { if index == 2 { throw failure }; return true },
                    signer: { if index == 3 { throw failure }; return signer })
                precondition(result == expected)
            }
        }

        // A prompt outlives the synchronous method that starts it. The
        // next operation must wait for the prompt result, including failure.
        let released = DispatchSemaphore(value: 0)
        var replies = [Int]()
        func reply(_ result: Result<Int, Error>) {
            replies.append((try? result.get()) ?? -1)
            if replies.count == 2 {
                precondition(replies == [-1, 2])
                print("Apple key lifecycle checks passed")
                exit(0)
            }
        }
        AppleKeyOperations.submit(reply) { done in
            DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(50)) {
                released.signal()
                done(.failure(AppleKeychain.Failure(status: errSecUserCanceled)))
            }
        }
        AppleKeyOperations.submit(reply) { done in
            precondition(released.wait(timeout: .now()) == .success)
            done(.success(2))
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(5)) {
            fatalError("Timed out waiting for key operation queue")
        }
        dispatchMain()
    }
}

// Build with AppleKeyLifecycle.swift. The reads below are synthetic and
// never call a Keychain API. Run the integration tests separately on Apple.
import Foundation
import Security

@main
struct AppleKeyLifecycleTests {
    static func main() {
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

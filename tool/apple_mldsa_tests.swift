// Run via check_xwing_apple.sh. All operations below use synthetic records.
import Foundation
import Security

private typealias Store = MLDSAKeyStore

private final class MemoryKeychain {
    private struct Item: Hashable {
        let service: String
        let account: String?
        let protected: Bool

        init(_ query: [String: Any], entitled: Bool) {
            service = query[kSecAttrService as String] as! String
            account = query[kSecAttrAccount as String] as? String
            protected = query[kSecUseDataProtectionKeychain as String] as? Bool == true
            precondition(entitled || !protected)
        }
    }

    private var entries = [Item: Data]()
    var failAddingProtected: Bool?
    var failRemovingProtected: Bool?
    var failProbe = false
    var isEmpty: Bool { entries.isEmpty }
    var fileValues: [Data] { entries.filter { !$0.key.protected }.map(\.value) }

    func dropFileItems() { entries = entries.filter { $0.key.protected } }

    func storage(entitled: Bool) -> Store.Storage {
        func item(_ query: [String: Any]) -> Item { Item(query, entitled: entitled) }
        return Store.Storage(useDataProtectionOnMac: entitled, contains: { query in
            if self.failProbe { throw AppleKeychain.Failure(status: errSecNotAvailable) }
            return self.entries[item(query)] != nil
        }, data: { self.entries[item($0)] }, add: { query in
            let key = item(query)
            guard self.failAddingProtected != key.protected, self.entries[key] == nil else { return false }
            self.entries[key] = query[kSecValueData as String] as? Data
            return true
        }, remove: { query in
            let key = item(query)
            guard self.failRemovingProtected != key.protected || self.entries[key] == nil else { return false }
            self.entries[key] = nil
            return true
        }, aliases: { query in
            let filter = item(query)
            return self.entries.keys.filter {
                $0.service == filter.service && $0.protected == filter.protected
            }.map {
                let account = $0.account!
                return account == "default" ? nil : String(account.dropFirst("alias:".count))
            }
        })
    }
}

@main
struct AppleMLDSATests {
    private static let record = MLDSAKeyRecord(parameterSet: .mlDsa65,
        keyBlob: Data([42]), publicKey: Data(repeating: 1, count: MLDSAParameterSet.mlDsa65.publicKeyLength))

    private static func save(_ alias: String?, _ storage: Store.Storage) -> Bool {
        Store.save(record, keyAlias: alias, accessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            storage: storage)
    }

    private static func checkEntitlementLoss() throws {
        let memory = MemoryKeychain()
        let entitled = memory.storage(entitled: true)
        let unentitled = memory.storage(entitled: false)
        let aliases: [String?] = [nil, "default", "signer"]
        for alias in aliases { precondition(save(alias, entitled)) }
        precondition(memory.fileValues == Array(repeating: Data([1]), count: aliases.count))
        for storage in [entitled, unentitled] {
            let inventory = try Store.aliases(storage: storage)
            precondition(inventory.count == aliases.count && Set(inventory) == Set(aliases))
        }
        for alias in aliases {
            precondition((try? Store.exists(alias, storage: unentitled)) == true)
            do {
                _ = try Store.record(alias, storage: unentitled)
                preconditionFailure("An inaccessible key must not appear absent")
            } catch let error as AppleKeychain.Failure {
                precondition(error.status == errSecNotAvailable)
            }
            precondition(!Store.delete(alias, storage: unentitled))
            precondition(!save(alias, unentitled))
            let original = try Store.record(alias, storage: entitled)
            precondition(original?.keyBlob == record.keyBlob)
            precondition(Store.delete(alias, storage: entitled))
            precondition((try? Store.exists(alias, storage: unentitled)) == false)
        }
        precondition(memory.isEmpty)
    }

    private static func checkMarkerRepair() throws {
        let memory = MemoryKeychain()
        let entitled = memory.storage(entitled: true)
        let unentitled = memory.storage(entitled: false)
        precondition(save("signer", entitled))
        memory.dropFileItems()
        for failProbe in [true, false] {
            memory.failProbe = failProbe
            memory.failAddingProtected = failProbe ? nil : false
            do {
                _ = try Store.record("signer", storage: entitled)
                preconditionFailure("Failed marker lookup or repair must block the read")
            } catch let error as AppleKeychain.Failure {
                precondition(error.status == errSecNotAvailable)
            }
            precondition(memory.fileValues.isEmpty)
        }
        memory.failAddingProtected = nil
        let repaired = try Store.record("signer", storage: entitled)
        precondition(repaired?.keyBlob == record.keyBlob && memory.fileValues == [Data([1])])
        precondition((try? Store.aliases(storage: unentitled)) == ["signer"])
        precondition(!Store.delete("signer", storage: unentitled))
        precondition(Store.delete("signer", storage: entitled) && memory.isEmpty)
    }

    private static func checkLegacyAndFailures() throws {
        let memory = MemoryKeychain()
        let entitled = memory.storage(entitled: true)
        let unentitled = memory.storage(entitled: false)
        for storage in [entitled, unentitled] {
            precondition(save(nil, unentitled))
            let legacy = try Store.record(nil, storage: storage)
            precondition(legacy?.keyBlob == record.keyBlob)
            precondition((try? Store.hasProtectionMarker(nil, storage: storage)) == false)
            precondition((try? Store.exists(nil, storage: storage)) == true)
            precondition(Store.delete(nil, storage: storage) && memory.isEmpty)
        }

        memory.failProbe = true
        precondition(!save(nil, unentitled) && !Store.delete(nil, storage: unentitled))
        precondition((try? Store.exists(nil, storage: unentitled)) == nil)
        memory.failProbe = false
        for protected in [false, true] {
            memory.failAddingProtected = protected
            precondition(!save(nil, entitled) && memory.isEmpty)
        }
        memory.failAddingProtected = nil
        for protected in [true, false] {
            precondition(save(nil, entitled))
            memory.failRemovingProtected = protected
            precondition(!Store.delete(nil, storage: entitled))
            precondition((try? Store.exists(nil, storage: unentitled)) == true)
            precondition(!Store.delete(nil, storage: unentitled))
            memory.failRemovingProtected = nil
            precondition(Store.delete(nil, storage: entitled) && memory.isEmpty)
        }
    }

    static func main() throws {
        try checkEntitlementLoss()
        try checkMarkerRepair()
        try checkLegacyAndFailures()
        print("Apple ML-DSA lifecycle checks passed")
    }
}

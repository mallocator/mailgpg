// CorrespondentStoreTests.swift
// MailGPGTests

import XCTest
@testable import MailGPG

final class CorrespondentStoreTests: XCTestCase {

    private typealias Record = @Sendable (CorrespondentStore, String) -> Void

    /// Each kind of evidence, by the name it is stored under.
    private static let evidence: [String: Record] = [
        "encryptedSendsByAddress": { $0.recordEncryptedSend(to: $1) },
        "pgpReceivedFromAddress": { $0.recordPGPReceived(from: $1) },
        "wkdKeyForAddress": { $0.recordWKDKey(for: $1) },
    ]

    private let suite = "CorrespondentStoreTests.\(UUID().uuidString)"
    private lazy var defaults = UserDefaults(suiteName: suite)!
    private lazy var store = CorrespondentStore(defaults: defaults)

    override func tearDown() {
        defaults.removePersistentDomain(forName: suite)
        super.tearDown()
    }

    /// Record many addresses at once, as Mail's threads do; returns them.
    private func recordAtOnce(_ record: @escaping Record) -> [String] {
        let addresses = (0..<100).map { "user\($0)@example.com" }
        let store = store
        DispatchQueue.concurrentPerform(iterations: addresses.count) { record(store, addresses[$0]) }
        return addresses
    }

    func testSimultaneousPinsAreAllKept() {
        let addresses = recordAtOnce { $0.pin(fingerprint: "KEY OF \($1)", for: $1) }
        let lost = addresses.filter { store.pinnedFingerprint(for: $0) != "KEY OF \($0)" }
        XCTAssertEqual(lost, [])
    }

    func testSimultaneousEvidenceIsAllKept() {
        for (name, record) in Self.evidence {
            let addresses = recordAtOnce(record)
            let kept = defaults.dictionary(forKey: name) ?? [:]
            XCTAssertEqual(addresses.filter { kept[$0] == nil }, [], name)
        }
    }

    func testPinMatchesInAnyLetterCaseAndTheSecondReplacesTheFirst() {
        store.pin(fingerprint: "FIRST", for: "Alice@Example.com")
        XCTAssertEqual(store.pinnedFingerprint(for: "alice@EXAMPLE.com"), "FIRST")

        store.pin(fingerprint: "SECOND", for: "ALICE@example.com")
        XCTAssertEqual(store.pinnedFingerprint(for: "Alice@Example.com"), "SECOND")
        XCTAssertNil(store.pinnedFingerprint(for: "bob@example.com"))
    }

    func testEachKindOfEvidenceCountsInAnyLetterCase() {
        for (name, record) in Self.evidence {
            let address = "\(name)@example.com"
            XCTAssertFalse(store.hasPGPEvidence(for: address), name)
            record(store, address.uppercased())
            XCTAssertTrue(store.hasPGPEvidence(for: address), name)
        }
        XCTAssertFalse(store.hasPGPEvidence(for: "stranger@example.com"))
    }

    /// Pins and evidence stored by earlier versions must survive an update.
    func testReadsTheStoredFormat() {
        defaults.set(["alice@example.com": "ALICEKEY"], forKey: "pinnedKeys")
        XCTAssertEqual(store.pinnedFingerprint(for: "alice@example.com"), "ALICEKEY")

        store.pin(fingerprint: "BOBKEY", for: "Bob@example.com")
        XCTAssertEqual(defaults.dictionary(forKey: "pinnedKeys") as? [String: String],
                       ["alice@example.com": "ALICEKEY", "bob@example.com": "BOBKEY"])

        for name in Self.evidence.keys {
            let address = "\(name)@example.com".lowercased()
            defaults.set([address: Date.distantPast], forKey: name)
            XCTAssertTrue(store.hasPGPEvidence(for: address), name)
        }
    }

    func testOnlyAddressesYouEncryptedToAreDueForAKeyCheckAWeekAfterTheLast() {
        let now = Date()
        store.recordPGPReceived(from: "reader@example.com")
        store.pin(fingerprint: "KEY", for: "pinned@example.com")
        for address in ["Alice@example.com", "bob@example.com"] { store.recordEncryptedSend(to: address) }
        XCTAssertEqual(store.addressesDueForKeyCheck(at: now), ["alice@example.com", "bob@example.com"])

        store.recordKeyCheck(for: "ALICE@example.com", at: now)
        XCTAssertEqual(store.addressesDueForKeyCheck(at: now), ["bob@example.com"])
        let week = CorrespondentStore.keyCheckInterval
        XCTAssertEqual(store.addressesDueForKeyCheck(at: now + week - 1), ["bob@example.com"])
        XCTAssertEqual(store.addressesDueForKeyCheck(at: now + week), ["alice@example.com", "bob@example.com"])
    }

    func testAReplacementKeyIsKeptUntilItIsCleared() {
        store.recordReplacementKey("NEW", for: "Alice@example.com")
        XCTAssertEqual(store.replacementKey(for: "alice@EXAMPLE.com"), "NEW")
        XCTAssertNil(store.replacementKey(for: "bob@example.com"))

        store.recordReplacementKey(nil, for: "alice@example.com")
        XCTAssertNil(store.replacementKey(for: "alice@example.com"))
    }

    func testReceivedMailAndWKDKeysAreWrittenOncePerDay() throws {
        for name in ["pgpReceivedFromAddress", "wkdKeyForAddress"] {
            let record = try XCTUnwrap(Self.evidence[name])
            let stored = { self.defaults.dictionary(forKey: name)?["alice@example.com"] as? Date }

            let today = Calendar.current.startOfDay(for: Date())
            defaults.set(["alice@example.com": today], forKey: name)
            record(store, "Alice@example.com")
            XCTAssertEqual(stored(), today, name)

            defaults.set(["alice@example.com": Date.distantPast], forKey: name)
            record(store, "Alice@example.com")
            XCTAssertTrue(Calendar.current.isDateInToday(try XCTUnwrap(stored())), name)
        }
    }
}

// KeyUpdateTests.swift
// MailGPGTests – the weekly check for revoked and replaced keys.

import XCTest
@testable import MailGPG

final class KeyUpdateTests: XCTestCase {

    /// Your homedir, and the correspondent's, whose public key you have.
    private var mine: TempGPGHomedir!
    private var theirs: TempGPGHomedir!
    /// Stands in for the configured keyserver and for the mail domain.
    private var keyserver: LocalKeyserver!
    private var domain: LocalKeyserver!

    private let suite = "KeyUpdateTests.\(UUID().uuidString)"
    private lazy var defaults = UserDefaults(suiteName: suite)!
    private lazy var store = CorrespondentStore(defaults: defaults)
    /// Both test homedirs hold a key for this address; yours is deleted.
    private var address: String { theirs.email }

    override func setUpWithError() throws {
        try super.setUpWithError()
        mine = try TempGPGHomedir()
        theirs = try TempGPGHomedir()
        keyserver = try LocalKeyserver()
        domain = try LocalKeyserver()
        _ = try mine.run(["--batch", "--yes", "--delete-secret-and-public-key", mine.fingerprint])
        try takeTheirKey()
        store.recordEncryptedSend(to: address)
    }

    private func takeTheirKey() throws {
        _ = try mine.run(["--batch", "--import"], input: try export(theirs))
        store.pin(fingerprint: theirs.fingerprint, for: address)
    }

    override func tearDownWithError() throws {
        mine = nil
        theirs = nil
        defaults.removePersistentDomain(forName: suite)
        try super.tearDownWithError()
    }

    // MARK: - Helpers

    private func service(keyservers: [String]? = nil) -> GPGServiceImpl {
        GPGServiceImpl(gnupgHome: mine.path, keyservers: keyservers ?? [keyserver.url], correspondents: store,
                       mailDomainLookup: ["--keyserver", domain.url,
                                          "--auto-key-locate", "clear,nodefault,keyserver"])
    }

    private func export(_ home: TempGPGHomedir, options: [String] = []) throws -> Data {
        let (key, stderr, code) = try home.run(["--armor"] + options + ["--export", home.fingerprint])
        XCTAssertEqual(code, 0, stderr)
        return key
    }

    private func armored(_ home: TempGPGHomedir, options: [String] = []) throws -> String {
        try XCTUnwrap(String(bytes: try export(home, options: options), encoding: .utf8))
    }

    /// Revoke the key in `home` with the certificate gpg made along with it.
    private func revoke(_ home: TempGPGHomedir) throws {
        let certificate = try String(
            contentsOfFile: "\(home.path)/openpgp-revocs.d/\(home.fingerprint).rev", encoding: .utf8)
        let (_, stderr, code) = try home.run(
            ["--batch", "--import"], input: Data(certificate.replacingOccurrences(of: ":-----", with: "-----").utf8))
        XCTAssertEqual(code, 0, stderr)
    }

    private func lookup(_ svc: GPGServiceImpl) throws -> KeyInfo? {
        var result: Data?
        let sem = DispatchSemaphore(value: 0)
        svc.lookupKey(email: address) { data, _, error in
            XCTAssertNil(error)
            result = data
            sem.signal()
        }
        sem.wait()
        return try result.map { try xpcDecode(KeyInfo.self, from: $0) }
    }

    private func status(_ svc: GPGServiceImpl) throws -> RecipientKeyStatus {
        RecipientKeyStatus(key: try lookup(svc), for: address, pinned: store.pinnedFingerprint(for: address))
    }

    private func encryptError(_ svc: GPGServiceImpl) -> Error? {
        var result: Error?
        let sem = DispatchSemaphore(value: 0)
        svc.encrypt(data: Data("Subject: Hi\n\nHello".utf8), recipientFingerprints: [theirs.fingerprint],
                    hiddenRecipientFingerprints: []) { _, error in
            result = error
            sem.signal()
        }
        sem.wait()
        return result
    }

    private func hasKey(_ fingerprint: String) throws -> Bool {
        try mine.run(["--list-keys", fingerprint]).2 == 0
    }

    private func nextWeek(_ weeks: Double = 1) -> Date {
        Date().addingTimeInterval(weeks * CorrespondentStore.keyCheckInterval + 60)
    }

    // MARK: - Revoked keys

    func testAKeyRevokedOnTheServerIsRefusedAfterTheUpdate() throws {
        let svc = service()
        XCTAssertEqual(try status(svc), .found)
        XCTAssertNil(encryptError(svc))

        try revoke(theirs)
        keyserver.armoredKey = try armored(theirs)
        svc.updateCorrespondentKeys()

        XCTAssertNotNil(encryptError(svc))
        XCTAssertEqual(try status(svc), .keyRevoked)
        XCTAssertEqual(store.pinnedFingerprint(for: address), theirs.fingerprint)
    }

    /// keys.openpgp.org strips the user IDs of every revoked key, and gpg
    /// imports no key without one (https://dev.gnupg.org/T4393).
    func testARevocationWithoutAUserIDArrivesToo() throws {
        try revoke(theirs)
        let withoutUserID = try armored(theirs, options: ["--export-filter", "keep-uid=mbox = nobody@example.com"])
        let (_, stderr, code) = try mine.run(["--batch", "--import"], input: Data(withoutUserID.utf8))
        XCTAssertNotEqual(code, 0, "gpg imports it by itself now: \(stderr)")
        XCTAssertNil(encryptError(service()))

        keyserver.armoredKey = withoutUserID
        service().updateCorrespondentKeys()

        XCTAssertNotNil(encryptError(service()))
        XCTAssertEqual(try status(service()), .keyRevoked)
    }

    func testARevocationPublishedByTheMailDomainArrives() throws {
        try revoke(theirs)
        domain.armoredKey = try armored(theirs)
        service().updateCorrespondentKeys()
        XCTAssertEqual(try status(service(keyservers: [])), .keyRevoked)
    }

    /// Another key's revocation says nothing about this one, and a server
    /// can't bring in a key nobody asked for.
    func testAKeyserversAnswerForAnotherKeyIsNotImported() throws {
        let other = try TempGPGHomedir()
        try revoke(other)
        for options in [[], ["--export-filter", "keep-uid=mbox = nobody@example.com"]] {
            defaults.removeObject(forKey: "keyCheckedForAddress")
            keyserver.armoredKey = try armored(other, options: options)
            service().updateCorrespondentKeys()
            XCTAssertGreaterThan(keyserver.requests, 0)
            XCTAssertFalse(try hasKey(other.fingerprint))
            XCTAssertEqual(try status(service()), .found)
        }
    }

    // MARK: - Replaced keys

    func testAKeyTheMailDomainPublishesInsteadStopsTheSendUntilVerified() throws {
        let new = try TempGPGHomedir()
        domain.armoredKey = try armored(new)
        let svc = service()
        svc.updateCorrespondentKeys()

        XCTAssertEqual(store.pinnedFingerprint(for: address), theirs.fingerprint)
        XCTAssertEqual(try lookup(svc)?.fingerprint, new.fingerprint)
        XCTAssertEqual(try status(svc), .keyChanged)

        // Verifying needs a key of your own to sign with.
        _ = try mine.run(["--batch", "--passphrase", "", "--quick-gen-key", "Me <me@example.com>"])
        let sem = DispatchSemaphore(value: 0)
        svc.lsignKey(fingerprint: new.fingerprint) { error in
            XCTAssertNil(error)
            sem.signal()
        }
        sem.wait()
        XCTAssertEqual(try lookup(svc)?.fingerprint, new.fingerprint)
        XCTAssertEqual(try status(svc), .found)
    }

    func testDeletingTheNewKeyKeepsTheOldOneAlsoAfterTheNextUpdate() throws {
        let new = try TempGPGHomedir()
        domain.armoredKey = try armored(new)
        let svc = service()
        svc.updateCorrespondentKeys()
        XCTAssertEqual(try status(svc), .keyChanged)

        _ = try mine.run(["--batch", "--yes", "--delete-keys", new.fingerprint])
        XCTAssertEqual(try status(svc), .found)
        for week in [1.0, 2.0] {
            let requests = domain.requests
            svc.updateCorrespondentKeys(at: nextWeek(week))
            XCTAssertGreaterThan(domain.requests, requests)
            XCTAssertFalse(try hasKey(new.fingerprint))
            XCTAssertEqual(try status(svc), .found)
        }
    }

    func testTheStopEndsOnceTheMailDomainPublishesTheOldKeyAgain() throws {
        let new = try TempGPGHomedir()
        domain.armoredKey = try armored(new)
        service().updateCorrespondentKeys()
        XCTAssertEqual(try status(service()), .keyChanged)

        domain.armoredKey = try armored(theirs)
        service().updateCorrespondentKeys(at: nextWeek())
        XCTAssertEqual(try status(service()), .found)
        XCTAssertEqual(try lookup(service())?.fingerprint, theirs.fingerprint)
    }

    // MARK: - Lookups

    /// Mail checks opened messages again only after a lookup that changed the
    /// keyring, also when the new key can't encrypt (MGP-138).
    func testALookupTellsWhetherItChangedTheKeyring() throws {
        for (usage, isFound) in [("default", true), ("sign", false)] {
            let email = "\(usage)@example.invalid"
            let (_, stderr, code) = try theirs.run(
                ["--batch", "--passphrase", "", "--quick-gen-key", email, "default", usage])
            XCTAssertEqual(code, 0, stderr)
            let (key, _, _) = try theirs.run(["--armor", "--export", email])
            keyserver.armoredKey = try XCTUnwrap(String(bytes: key, encoding: .utf8))

            for expected in [true, false] {
                let replied = expectation(description: "reply")
                service().lookupKey(email: email) { data, changed, error in
                    XCTAssertNil(error)
                    XCTAssertEqual(data != nil, isFound, usage)
                    XCTAssertEqual(changed, expected, usage)
                    replied.fulfill()
                }
                wait(for: [replied], timeout: 60)
            }
        }
    }

    // MARK: - Expired keys

    /// Let their key expire, or only its `subkey`, and take the expired copy
    /// into your keyring.
    private func expireTheirKey(subkey: String? = nil) throws {
        try setExpiry("seconds=1", subkey: subkey)
        Thread.sleep(forTimeInterval: 2)
        try takeTheirKey()
    }

    private func setExpiry(_ expiry: String, subkey: String?) throws {
        let (_, stderr, code) = try theirs.run(
            ["--batch", "--quick-set-expire", theirs.fingerprint, expiry] + (subkey.map { [$0] } ?? []))
        XCTAssertEqual(code, 0, stderr)
    }

    /// The keyserver, then the mail domain, has the renewed key.
    private func checkRenewal(subkey: String? = nil) throws {
        for (server, viaWKD) in [(keyserver!, false), (domain!, true)] {
            let asked = [domain.requests, keyserver.requests]
            try expireTheirKey(subkey: subkey)
            XCTAssertEqual(try status(service()), .notFound)
            XCTAssertNotNil(encryptError(service()))
            XCTAssertEqual([domain.requests, keyserver.requests], asked.map { $0 + 1 })

            try setExpiry("0", subkey: subkey)
            server.armoredKey = try armored(theirs)
            let key = try XCTUnwrap(try lookup(service()))
            XCTAssertEqual(key.fingerprint, theirs.fingerprint)
            XCTAssertEqual(key.viaWKD, viaWKD)
            XCTAssertEqual(try status(service()), .found)
            XCTAssertNil(encryptError(service()))
            server.armoredKey = nil
        }
    }

    func testAnExpiredKeyIsRenewedByTheLookup() throws {
        try checkRenewal()
    }

    func testAKeyWithAnExpiredEncryptionSubkeyIsRenewedByTheLookup() throws {
        _ = try mine.run(["--batch", "--yes", "--delete-keys", theirs.fingerprint])
        theirs = try TempGPGHomedir(signOnlyPrimary: true)
        try takeTheirKey()
        let (listing, _, _) = try theirs.run(["--list-keys", "--with-colons"])
        let fingerprints = try XCTUnwrap(String(bytes: listing, encoding: .utf8)).split(separator: "\n")
            .filter { $0.hasPrefix("fpr:") }
            .map { String($0.split(separator: ":", omittingEmptySubsequences: false)[9]) }
        XCTAssertEqual(fingerprints.count, 2)
        try checkRenewal(subkey: fingerprints.last)
    }

    func testAnotherKeyFoundForAnExpiredPinnedOneStopsTheSend() throws {
        let new = try TempGPGHomedir()
        try expireTheirKey()
        keyserver.armoredKey = try armored(new)

        XCTAssertEqual(try lookup(service())?.fingerprint, new.fingerprint)
        XCTAssertEqual(try status(service()), .keyChanged)
        XCTAssertEqual(store.pinnedFingerprint(for: address), theirs.fingerprint)
    }

    func testAUsableKeyIsLookedUpWithoutAskingAnybody() throws {
        keyserver.armoredKey = try armored(theirs)
        domain.armoredKey = try armored(theirs)
        XCTAssertEqual(try status(service()), .found)
        XCTAssertEqual([domain.requests, keyserver.requests], [0, 0])
    }

    // MARK: - What is asked, and when

    func testAnUnreachableServerLeavesTheKeysAsTheyAre() throws {
        let before = try lookup(service())
        let svc = GPGServiceImpl(gnupgHome: mine.path, keyservers: ["hkp://localhost:1"], correspondents: store,
                                 mailDomainLookup: ["--keyserver", "hkp://localhost:1",
                                                    "--auto-key-locate", "clear,nodefault,keyserver"])
        svc.updateCorrespondentKeys()
        XCTAssertEqual(try lookup(svc), before)
        XCTAssertNil(encryptError(svc))
    }

    func testEachAddressIsAskedAboutOnceAWeek() {
        let svc = service()
        svc.updateCorrespondentKeys()
        XCTAssertEqual([domain.requests, keyserver.requests], [1, 1])

        // A new instance, as after a restart.
        service().updateCorrespondentKeys(at: Date().addingTimeInterval(6 * 24 * 60 * 60))
        XCTAssertEqual([domain.requests, keyserver.requests], [1, 1])

        service().updateCorrespondentKeys(at: nextWeek())
        XCTAssertEqual([domain.requests, keyserver.requests], [2, 2])
    }

    func testNobodyIsAskedAboutAKeyYouNeverEncryptedToOrDeleted() throws {
        defaults.removeObject(forKey: "encryptedSendsByAddress")
        store.recordPGPReceived(from: address)
        service().updateCorrespondentKeys()
        XCTAssertEqual([domain.requests, keyserver.requests], [0, 0])

        store.recordEncryptedSend(to: address)
        _ = try mine.run(["--batch", "--yes", "--delete-keys", theirs.fingerprint])
        keyserver.armoredKey = try armored(theirs)
        service().updateCorrespondentKeys()
        XCTAssertEqual([domain.requests, keyserver.requests], [0, 0])
        XCTAssertFalse(try hasKey(theirs.fingerprint))
    }

    // MARK: - Packets

    func testOnlyRevocationsDirectlyAfterThePrimaryKeyAreCutOut() {
        let key: [UInt8] = [0x99, 0x00, 0x03, 4, 1, 2]
        let oldFormat: [UInt8] = [0x88, 0x03, 4, 0x20, 9]
        let newFormat: [UInt8] = [0xc2, 0x03, 4, 0x20, 8]
        let twoByteLength: [UInt8] = [0xc2, 0xc0, 0x00, 4, 0x20] + [UInt8](repeating: 7, count: 190)
        let directSignature: [UInt8] = [0x88, 0x03, 4, 0x1f, 9]
        let userID: [UInt8] = [0xb4, 0x01, 0x61]
        XCTAssertEqual(
            OpenPGPPackets.keyRevocations(in: Data(
                key + oldFormat + directSignature + newFormat + twoByteLength + userID + oldFormat)),
            [Data(oldFormat), Data(newFormat), Data(twoByteLength)])
    }

    func testBrokenPacketsGiveNoRevocation() {
        let key: [UInt8] = [0x99, 0x00, 0x03, 4, 1, 2]
        let broken: [[UInt8]] = [
            [], [0x99], [0x99, 0xff], [0x88, 0x03, 4, 0x20, 9],
            key + [0x88], key + [0x88, 0x09, 4, 0x20], key + [0x8b, 4, 0x20], key + [0xc2, 0xe1, 4, 0x20],
            key + [0xc2, 0xff, 0xff, 0xff], key + [0x88, 0x01, 4], key + [0x88, 0x03, 3, 0x20, 9]
        ]
        for bytes in broken {
            XCTAssertEqual(OpenPGPPackets.keyRevocations(in: Data(bytes)), [], "\(bytes)")
        }
    }
}

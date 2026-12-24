// GPGKeyManagementTests.swift
// MailGPGTests – integration tests for key management operations.

import XCTest
@testable import MailGPG

final class GPGKeyManagementTests: XCTestCase {

    var homedir: TempGPGHomedir!
    var svc: GPGServiceImpl!

    override func setUpWithError() throws {
        try super.setUpWithError()
        homedir = try TempGPGHomedir()
        svc = GPGServiceImpl(gnupgHome: homedir.path)
    }

    override func tearDownWithError() throws {
        homedir = nil
        svc = nil
        try super.tearDownWithError()
    }

    // MARK: - Semaphore helper

    /// Synchronously call a callback-based method and return its result.
    /// `block` receives a completion handler; call it to unblock and return the value.
    func wait<T>(_ block: (@escaping (T) -> Void) -> Void) -> T {
        var result: T!
        let sem = DispatchSemaphore(value: 0)
        block { value in result = value; sem.signal() }
        sem.wait()
        return result
    }

    private func assertEncodingFailed(
        _ error: Error?,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        guard let error else {
            XCTFail("Expected encodingFailed error", file: file, line: line)
            return
        }
        let nsError = error as NSError
        XCTAssertEqual(nsError.domain, GPGXPCErrorDomain, file: file, line: line)
        XCTAssertEqual(nsError.code, GPGXPCError.encodingFailed.rawValue, file: file, line: line)
    }

    // MARK: - List keys

    func testListSecretKeys() throws {
        let sem = DispatchSemaphore(value: 0)
        var keys: [KeyInfo]?
        svc.listSecretKeys { data, error in
            XCTAssertNil(error)
            keys = data.flatMap { try? xpcDecode([KeyInfo].self, from: $0) }
            sem.signal()
        }
        sem.wait()

        let k = try XCTUnwrap(keys)
        XCTAssertEqual(k.count, 1)
        XCTAssertEqual(k[0].fingerprint, homedir.fingerprint)
        XCTAssertEqual(k[0].email, homedir.email)
        XCTAssertTrue(k[0].hasSecretKey)
    }

    func testListPublicKeys() throws {
        let other = try addPublicKey(uid: "Bob <bob@example.com>", email: "bob@example.com")

        let keys = try publicKeys()
        XCTAssertEqual(Set(keys.map(\.fingerprint)), [homedir.fingerprint, other])
        let own = try XCTUnwrap(keys.first { $0.fingerprint == homedir.fingerprint })
        XCTAssertFalse(own.isRevoked)
        XCTAssertTrue(own.hasSecretKey, "Your own key has a secret key")
        XCTAssertFalse(try XCTUnwrap(keys.first { $0.fingerprint == other }).hasSecretKey)
    }

    private func publicKeys() throws -> [KeyInfo] {
        let (data, error): (Data?, Error?) = wait { done in svc.listPublicKeys { done(($0, $1)) } }
        XCTAssertNil(error)
        return try xpcDecode([KeyInfo].self, from: XCTUnwrap(data))
    }

    // MARK: - Import / Export

    // MARK: - Autocrypt import

    private func importAutocrypt(_ keyData: Data, addr: String) -> (KeyInfo?, Error?) {
        wait { done in
            svc.importAutocryptKey(keyData: keyData, addr: addr) { data, _, error in
                done((data.flatMap { try? xpcDecode(KeyInfo.self, from: $0) }, error))
            }
        }
    }

    private func addUserID(_ userID: String) throws {
        let (_, stderr, code) = try homedir.run(
            ["--batch", "--pinentry-mode", "loopback", "--passphrase", "",
             "--quick-add-uid", homedir.fingerprint, userID])
        XCTAssertEqual(code, 0, "Adding a UID failed: \(stderr)")
    }

    /// The colon-listing records of `kind` (pub, uid, fpr, …) for `keys`.
    private func records(_ kind: String, _ keys: [String] = []) throws -> [Substring] {
        let (out, _, _) = try homedir.run(["--list-keys", "--with-colons"] + keys)
        return try XCTUnwrap(String(data: out, encoding: .utf8)).split(separator: "\n")
            .filter { $0.hasPrefix(kind + ":") }
    }

    private func publicKeyCount() throws -> Int {
        try records("pub").count
    }

    /// An unprotected secret key with the user's own address would become the
    /// signing key on the next send.
    func testAutocryptImportRejectsSecretKey() throws {
        let (secret, _, code) = try homedir.run(["--export-secret-keys", homedir.fingerprint])
        XCTAssertEqual(code, 0)
        let fp = homedir.fingerprint
        _ = try homedir.run(["--batch", "--yes", "--delete-secret-and-public-key", fp])

        let (key, error) = importAutocrypt(secret, addr: homedir.email)
        XCTAssertNil(key)
        XCTAssertNotNil(error)
        XCTAssertEqual(try publicKeyCount(), 0, "Nothing may be imported")
        let (secrets, _, _) = try homedir.run(["--list-secret-keys", "--with-colons"])
        XCTAssertTrue(secrets.isEmpty, "No secret key may be imported")
    }

    func testAutocryptImportRejectsTwoKeys() throws {
        let (_, genErr, genCode) = try homedir.run(
            ["--batch", "--pinentry-mode", "loopback", "--passphrase", "",
             "--quick-gen-key", "Other <other@example.com>", "ed25519", "sign", "0"])
        XCTAssertEqual(genCode, 0, "Key generation failed: \(genErr)")
        let otherFP = try XCTUnwrap(records("fpr", ["other@example.com"]).first?
            .split(separator: ":", omittingEmptySubsequences: false)[9])
        let (both, _, _) = try homedir.run(["--export", homedir.fingerprint, String(otherFP)])
        _ = try homedir.run(["--batch", "--yes", "--delete-secret-and-public-key", String(otherFP)])

        let (key, error) = importAutocrypt(both, addr: homedir.email)
        XCTAssertNil(key)
        XCTAssertNotNil(error)
        XCTAssertEqual(try publicKeyCount(), 1, "The second key may not be imported")
    }

    /// A user ID for someone else would let the sender sign mail as them.
    func testAutocryptImportKeepsOnlySenderUID() throws {
        let fp = homedir.fingerprint
        try addUserID("Bank <alice@bank.example>")
        let (keyData, _, _) = try homedir.run(["--export", fp])
        _ = try homedir.run(["--batch", "--yes", "--delete-secret-and-public-key", fp])

        let (key, error) = importAutocrypt(keyData, addr: homedir.email.uppercased())
        XCTAssertNil(error, "Import error: \(String(describing: error))")
        XCTAssertEqual(key?.fingerprint, fp)

        let uids = try records("uid", [fp])
        XCTAssertEqual(uids.count, 1)
        XCTAssertTrue(uids.first?.contains(homedir.email) ?? false)
    }

    /// Every mail of a sender carries the key; only a new or updated one makes
    /// Mail's messages worth checking again (MGP-128).
    func testAutocryptImportTellsWhetherTheKeyringChanged() throws {
        let fp = homedir.fingerprint
        let (keyData, _, _) = try homedir.run(["--export", fp])
        let expiry = try homedir.run(
            ["--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--quick-set-expire", fp, "1y"])
        XCTAssertEqual(expiry.2, 0)
        let (renewed, _, _) = try homedir.run(["--export", fp])
        _ = try homedir.run(["--batch", "--yes", "--delete-secret-and-public-key", fp])

        let changes = [keyData, keyData, renewed, renewed].map { data in
            wait { done in
                svc.importAutocryptKey(keyData: data, addr: homedir.email) { _, changed, error in
                    XCTAssertNil(error)
                    done(changed)
                }
            }
        }
        XCTAssertEqual(changes, [true, false, true, false])
    }

    func testAutocryptImportRejectsKeyWithoutSenderUID() throws {
        let fp = homedir.fingerprint
        let (keyData, _, _) = try homedir.run(["--export", fp])
        _ = try homedir.run(["--batch", "--yes", "--delete-secret-and-public-key", fp])

        let (key, error) = importAutocrypt(keyData, addr: "someone@example.com")
        XCTAssertNil(key)
        XCTAssertNotNil(error)
        XCTAssertEqual(try publicKeyCount(), 0)
    }

    func testAutocryptImportRejectsAddressThatBreaksFilter() throws {
        let (keyData, _, _) = try homedir.run(["--export", homedir.fingerprint])
        let (_, error) = importAutocrypt(keyData, addr: "a@x.example || mbox =~ @")
        assertEncodingFailed(error)
    }

    // MARK: - Autocrypt export (MGP-102)

    private func exportAutocrypt(addr: String) -> (Data?, Error?) {
        wait { done in
            svc.exportAutocryptKey(fingerprint: homedir.fingerprint, addr: addr) { done(($0, $1)) }
        }
    }

    /// The user's other addresses on the key are nobody's business.
    func testAutocryptExportHoldsOnlySenderUID() throws {
        try addUserID("Private <private@example.net>")
        try addUserID("Lookalike <not\(homedir.email)>")

        let (keyData, error) = exportAutocrypt(addr: homedir.email.uppercased())
        XCTAssertNil(error, "Export error: \(String(describing: error))")
        let (out, _, _) = try homedir.run(["--show-keys", "--with-colons"], input: XCTUnwrap(keyData))
        let listing = try XCTUnwrap(String(data: out, encoding: .utf8)).split(separator: "\n")
        let uids = listing.filter { $0.hasPrefix("uid:") }
        XCTAssertEqual(uids.count, 1, "\(uids)")
        XCTAssertTrue(uids.first?.contains("<\(homedir.email)>") ?? false, "\(uids)")
        XCTAssertEqual(listing.filter { $0.hasPrefix("pub:") }.count, 1)
    }

    /// `armor` in gpg.conf put ASCII armour into `keydata` (MGP-148).
    func testAutocryptExportIsBinaryWithArmorInConfig() throws {
        let (expected, _) = exportAutocrypt(addr: homedir.email)
        try "armor\n".write(toFile: homedir.path + "/gpg.conf", atomically: true, encoding: .utf8)
        let (keyData, error) = exportAutocrypt(addr: homedir.email)
        XCTAssertNil(error)
        XCTAssertEqual(try XCTUnwrap(keyData), try XCTUnwrap(expected))
        // The top bit marks an OpenPGP packet; armour is ASCII.
        XCTAssertEqual(keyData?.first.map { $0 & 0x80 }, 0x80)
    }

    /// gpg exits 0 here and writes the key without any user ID.
    func testAutocryptExportFailsWithoutSenderUID() {
        let (keyData, error) = exportAutocrypt(addr: "someone@example.com")
        XCTAssertNil(keyData)
        XCTAssertNotNil(error)
    }

    func testAutocryptExportFailsForRevokedSenderUID() throws {
        try addUserID("Retired <retired@example.net>")
        let (_, stderr, code) = try homedir.run(
            ["--batch", "--pinentry-mode", "loopback", "--passphrase", "",
             "--quick-revoke-uid", homedir.fingerprint, "Retired <retired@example.net>"])
        XCTAssertEqual(code, 0, "Revoking the UID failed: \(stderr)")

        let (keyData, error) = exportAutocrypt(addr: "retired@example.net")
        XCTAssertNil(keyData)
        XCTAssertNotNil(error)
    }

    func testAutocryptExportRejectsAddressThatBreaksFilter() {
        let email = homedir.email
        for addr in ["", "no-at-sign", "a b@x.example", "\(email) ", "\(email)\n", "\"\(email)\"",
                     "\(email)||mbox=~@", "\(email)&&uid=~x", "a@x.example || mbox =~ @", "a\\@x.example"] {
            let (keyData, error) = exportAutocrypt(addr: addr)
            XCTAssertNil(keyData, addr.debugDescription)
            assertEncodingFailed(error)
        }
    }

    // MARK: - Delete

    func testDeletePublicKey() throws {
        let fp = homedir.fingerprint

        // Must delete secret key before the public key
        let (_, _, _) = try homedir.run(["--batch", "--yes", "--delete-secret-key", fp])

        let sem = DispatchSemaphore(value: 0)
        var deleteError: Error?
        svc.deleteKey(fingerprint: fp) { error in
            deleteError = error
            sem.signal()
        }
        sem.wait()
        XCTAssertNil(deleteError, "deleteKey returned error: \(String(describing: deleteError))")

        // Confirm the key is gone
        let listSem = DispatchSemaphore(value: 0)
        var keys: [KeyInfo]?
        svc.listPublicKeys { data, _ in
            keys = data.flatMap { try? xpcDecode([KeyInfo].self, from: $0) }
            listSem.signal()
        }
        listSem.wait()
        XCTAssertEqual(keys?.count ?? -1, 0, "Key should have been deleted")
    }

    /// gpg refuses to delete the public half of a key whose secret half is here.
    func testDeleteKeyKeepsOwnKey() throws {
        let fp = homedir.fingerprint
        let error = wait { done in svc.deleteKey(fingerprint: fp) { done($0) } }

        let message = try XCTUnwrap(error?.localizedDescription)
        XCTAssertEqual(message, GPGXPCError.ownKeyNotDeletedMessage)
        XCTAssertFalse(message.contains("gpg --"), "No delete command: a badly pasted fingerprint can match another key")
        let (secret, _, _) = try homedir.run(["--list-secret-keys", "--with-colons", fp])
        XCTAssertTrue(try XCTUnwrap(String(data: secret, encoding: .utf8)).contains(fp), "Secret half must stay")
        XCTAssertEqual(try publicKeys().map(\.fingerprint), [fp], "Public half must stay")
    }

    func testDeleteKeyRejectsInvalidFingerprint() {
        let error = wait { done in
            svc.deleteKey(fingerprint: "DEADBEEF\nAABBCCDD112233441122334411223344AABBCCDD") { done($0) }
        }
        assertEncodingFailed(error)
    }

    // MARK: - Trust

    func testSetTrustLevel() throws {
        let fp = homedir.fingerprint

        let sem = DispatchSemaphore(value: 0)
        var setError: Error?
        svc.setTrust(fingerprint: fp, level: TrustLevel.full.rawValue) { error in
            setError = error
            sem.signal()
        }
        sem.wait()
        XCTAssertNil(setError, "setTrust returned error: \(String(describing: setError))")

        // Verify the trust level is reflected in the key listing
        let listSem = DispatchSemaphore(value: 0)
        var keys: [KeyInfo]?
        svc.listPublicKeys { data, _ in
            keys = data.flatMap { try? xpcDecode([KeyInfo].self, from: $0) }
            listSem.signal()
        }
        listSem.wait()

        let key = try XCTUnwrap(keys?.first)
        XCTAssertEqual(key.trustLevel, .full, "Trust level should be .full after setTrust")
    }

    /// MGP-110: a key you never touched has no owner trust, and both choices
    /// that gpg writes with their own letters come back as chosen.
    func testOwnerTrustOfImportedKeyIsNotSetUntilChosen() throws {
        let email = "carol@example.com"
        let fp = try addPublicKey(uid: "Carol <\(email)>", email: email)
        // gpg trusts a key it generated; only one that comes from outside has no value.
        let (exported, _, _) = try homedir.run(["--export", fp])
        _ = try homedir.run(["--batch", "--yes", "--delete-keys", fp])
        let (_, importErr, importCode) = try homedir.run(["--batch", "--import"], input: exported)
        XCTAssertEqual(importCode, 0, "Import failed: \(importErr)")
        func ownerTrust() throws -> TrustLevel { try XCTUnwrap(localListing(email).first).trustLevel }

        XCTAssertEqual(try ownerTrust(), .unknown, "Freshly imported")
        for level in [TrustLevel.none, .unknown] {
            XCTAssertNil(wait { done in svc.setTrust(fingerprint: fp, level: level.rawValue) { done($0) } })
            XCTAssertEqual(try ownerTrust(), level, "After choosing \(level.displayName)")
        }
    }

    func testSetTrustRejectsInvalidFingerprint() {
        let error = wait { done in
            svc.setTrust(fingerprint: "DEADBEEF\nAABBCCDD112233441122334411223344AABBCCDD",
                         level: TrustLevel.full.rawValue) { done($0) }
        }
        assertEncodingFailed(error)
    }

    // MARK: - Local sign (lsign)

    func testLsignKey() throws {
        let fp = homedir.fingerprint

        // lsignKey creates a local (non-exportable) signature on the key —
        // it's the mechanism users use to mark a key as "trusted for this machine".
        let (error) = wait { done in svc.lsignKey(fingerprint: fp) { done($0) } }
        XCTAssertNil(error, "lsignKey returned error: \(String(describing: error))")

        // After lsigning our own key the validity should advance to at least .full
        // (GPG considers a key valid when it has enough trusted signatures).
        let keys = wait { done in
            svc.listPublicKeys { data, _ in
                done(data.flatMap { try? xpcDecode([KeyInfo].self, from: $0) } ?? [])
            }
        }
        let key = try XCTUnwrap(keys.first)
        // A local signature by an ultimately-trusted key (our own) makes validity full.
        XCTAssertTrue(
            key.validity == .full || key.validity == .ultimate,
            "Expected validity .full or .ultimate after lsign, got \(key.validity)")
    }

    func testLsignKeyRejectsInvalidFingerprint() {
        let error = wait { done in
            svc.lsignKey(fingerprint: "--batch") { done($0) }
        }
        assertEncodingFailed(error)
    }

    /// The MGP-6 review's scenario: Mallory's key is lsigned for his own
    /// address, he adds the user ID alice@bank and the key is re-imported.
    /// Returns the key's fingerprint.
    private func lsignedKeyWithUIDAddedLater() throws -> String {
        try addKey(uid: "Mallory <mallory@example.com>")
        let fp = String(try XCTUnwrap(records("fpr", ["mallory@example.com"]).first?
            .split(separator: ":", omittingEmptySubsequences: false)[9]))
        let (_, uidErr, uidCode) = try homedir.run(
            ["--batch", "--pinentry-mode", "loopback", "--passphrase", "",
             "--quick-add-uid", fp, "Alice <alice@bank.example>"])
        XCTAssertEqual(uidCode, 0, "Adding a UID failed: \(uidErr)")
        let (withAlice, _, _) = try homedir.run(["--export", fp])
        _ = try homedir.run(["--batch", "--yes", "--delete-secret-and-public-key", fp])

        // Before: only Mallory's own user ID, which the user lsigns.
        _ = try homedir.run(["--batch", "--import-filter", "keep-uid=mbox = mallory@example.com",
                             "--import"], input: withAlice)
        XCTAssertNil(wait { done in svc.lsignKey(fingerprint: fp) { done($0) } })
        // After: the key comes back with the user ID he added.
        let (_, importErr, importCode) = try homedir.run(["--batch", "--import"], input: withAlice)
        XCTAssertEqual(importCode, 0, "Re-import failed: \(importErr)")
        return fp
    }

    /// The key shows full validity; the user ID added later does not.
    func testLsignedKeyDoesNotVouchForUIDAddedLater() throws {
        let fp = try lsignedKeyWithUIDAddedLater()

        let key = try XCTUnwrap(svc.resolveKey(email: "alice@bank.example"))
        XCTAssertEqual(key.fingerprint, fp)
        XCTAssertEqual(key.validity, .full, "The key itself is lsigned")
        XCTAssertTrue(key.isTrusted(for: "mallory@example.com"))
        XCTAssertFalse(key.isTrusted(for: "Alice@Bank.example"))
        XCTAssertFalse(key.isVerified, "The key page and list may not call it verified")
        XCTAssertTrue(key.isPGPEvidence(for: "mallory@example.com"))
        XCTAssertFalse(key.isPGPEvidence(for: "alice@bank.example"))
        XCTAssertEqual(key.weakestValidity, .none)
        XCTAssertTrue(key.replacesPin("ALICES0REAL0KEY", for: "alice@bank.example"),
                      "Alice's pinned key may not be replaced silently")
        XCTAssertFalse(key.replacesPin("ALICES0REAL0KEY", for: "mallory@example.com"))
        XCTAssertFalse(key.replacesPin(fp, for: "alice@bank.example"))
        XCTAssertFalse(key.replacesPin(nil, for: "alice@bank.example"))
    }

    /// Verifying such a key again, the step the "Key changed" error asks for,
    /// certifies the user ID added later.
    func testLsignCertifiesUIDAddedLater() throws {
        let fp = try lsignedKeyWithUIDAddedLater()

        let error = wait { done in svc.lsignKey(fingerprint: fp) { done($0) } }
        XCTAssertNil(error, "lsignKey returned error: \(String(describing: error))")

        let key = try XCTUnwrap(svc.resolveKey(email: "alice@bank.example"))
        XCTAssertTrue(key.isTrusted(for: "alice@bank.example"))
        XCTAssertTrue(key.isVerified)
        XCTAssertTrue(key.isPGPEvidence(for: "alice@bank.example"))
        XCTAssertFalse(key.replacesPin("ALICES0REAL0KEY", for: "alice@bank.example"))
    }

    // MARK: - Resolve by address

    /// Add a key with the single user ID `uid` to the test homedir.
    /// Generates a key for `uid`, keeps only its public half, returns its fingerprint.
    private func addPublicKey(uid: String, email: String) throws -> String {
        try addKey(uid: uid)
        let fp = String(try XCTUnwrap(records("fpr", [email]).first?
            .split(separator: ":", omittingEmptySubsequences: false)[9]))
        _ = try homedir.run(["--batch", "--yes", "--delete-secret-keys", fp])
        return fp
    }

    /// MGP-57 review: Bob's key is fully valid through a trusted introducer's
    /// certification. That is not your verification: no evidence, and Manage
    /// Keys still offers Verify, which then makes it both.
    func testIntroducedKeyIsNotVerifiedUntilYouLsign() throws {
        try addKey(uid: "Intro <intro@example.com>")
        let intro = String(try XCTUnwrap(records("fpr", ["intro@example.com"]).first?
            .split(separator: ":", omittingEmptySubsequences: false)[9]))
        try addKey(uid: "Bob <bob@example.com>")
        let bob = String(try XCTUnwrap(records("fpr", ["bob@example.com"]).first?
            .split(separator: ":", omittingEmptySubsequences: false)[9]))
        let (_, signErr, signCode) = try homedir.run(
            ["--batch", "--pinentry-mode", "loopback", "--passphrase", "", "-u", intro, "--quick-sign-key", bob])
        XCTAssertEqual(signCode, 0, "Introducer signature failed: \(signErr)")
        _ = try homedir.run(["--batch", "--yes", "--delete-secret-keys", intro, bob])
        _ = try homedir.run(["--batch", "--quick-lsign-key", intro])
        _ = try homedir.run(["--import-ownertrust"], input: Data("\(intro):5:\n".utf8))
        _ = try homedir.run(["--batch", "--check-trustdb"])

        let introduced = try XCTUnwrap(svc.resolveKey(email: "bob@example.com"))
        XCTAssertTrue(introduced.isTrusted(for: "bob@example.com"), "Full validity through the introducer")
        XCTAssertFalse(introduced.isVerified, "Manage Keys must still offer Verify")
        XCTAssertFalse(introduced.isPGPEvidence(for: "bob@example.com"))

        XCTAssertNil(wait { done in svc.lsignKey(fingerprint: bob) { done($0) } })
        let verified = try XCTUnwrap(svc.resolveKey(email: "bob@example.com"))
        XCTAssertTrue(verified.isVerified)
        XCTAssertTrue(verified.isPGPEvidence(for: "bob@example.com"))
    }

    /// A certification you made with your own key outside Manage Keys is your
    /// verification too; gpg adds no local signature next to it.
    func testOwnExportableCertificationIsVerification() throws {
        let carol = try addPublicKey(uid: "Carol <carol@example.com>", email: "carol@example.com")
        let (_, signErr, signCode) = try homedir.run(
            ["--batch", "--pinentry-mode", "loopback", "--passphrase", "",
             "-u", homedir.fingerprint, "--quick-sign-key", carol])
        XCTAssertEqual(signCode, 0, "Signing failed: \(signErr)")

        let keys = wait { done in
            svc.listPublicKeys { data, _ in
                done(data.flatMap { try? xpcDecode([KeyInfo].self, from: $0) } ?? [])
            }
        }
        let key = try XCTUnwrap(keys.first { $0.fingerprint == carol })
        XCTAssertTrue(key.isVerified)
        XCTAssertTrue(key.isPGPEvidence(for: "carol@example.com"))
    }

    private func addKey(uid: String) throws {
        let (_, stderr, code) = try homedir.run(
            ["--batch", "--pinentry-mode", "loopback", "--passphrase", "",
             "--quick-gen-key", uid, "ed25519", "sign", "never"])
        XCTAssertEqual(code, 0, "Key generation failed: \(stderr)")
    }

    /// What step 1 of `resolveKey` gets from gpg when it searches for `email`.
    private func localListing(_ email: String) throws -> [KeyInfo] {
        let (out, _, _) = try homedir.run(["--list-keys", "--with-colons", "--fixed-list-mode", email])
        return svc.parseColonOutput(String(data: out, encoding: .utf8) ?? "", wantSecretKeys: false)
    }

    func testUsableKey_ignoresSubstringMatch() throws {
        // gpg matches a bare address as a substring of the user ID, so its
        // listing for bob holds Mallory's key.
        try addKey(uid: "Mallory <notbob@example.com>")
        let listing = try localListing("bob@example.com")
        XCTAssertEqual(listing.map(\.emails), [["notbob@example.com"]])
        XCTAssertNil(svc.usableKey(for: "bob@example.com", in: listing))
    }

    func testUsableKey_picksTheKeyCarryingTheAddress() throws {
        try addKey(uid: "Mallory <notbob@example.com>")
        try addKey(uid: "Bob <bob@example.com>")
        let key = svc.usableKey(for: "Bob@Example.com", in: try localListing("bob@example.com"))
        XCTAssertEqual(key?.emails, ["bob@example.com"])
    }

    func testResolveKey_findsBareAddressKeyLocally() throws {
        try addKey(uid: "bare@example.com")
        let key = try svc.resolveKey(email: "bare@example.com")
        XCTAssertEqual(key?.email, "bare@example.com")
    }

    func testResolveKey_addressCannotInjectGPGOptions() throws {
        // gpg reads options after operands too, and `--log-file=/path/x@y`
        // is a valid address, e.g. a From header of an incoming mail.
        let logPath = homedir.path + "/injected@example.com"
        let key = try svc.resolveKey(email: "--log-file=\(logPath)")
        XCTAssertNil(key)
        XCTAssertFalse(FileManager.default.fileExists(atPath: logPath), "gpg took the address as an option")
    }

    func testUsableKey_forEncryptionSkipsSignOnlyKey() throws {
        // A key whose encryption subkey is gone or expired lists fine but
        // makes gpg refuse to encrypt.
        try addKey(uid: "Signer <signer@example.com>")
        let listing = try localListing("signer@example.com")
        XCTAssertNotNil(svc.usableKey(for: "signer@example.com", in: listing))
        XCTAssertNil(svc.usableKey(for: "signer@example.com", in: listing, forEncryption: true))
        XCTAssertNotNil(svc.usableKey(for: homedir.email, in: try localListing(homedir.email), forEncryption: true))
    }

    func testUsableKey_forEncryptionSkipsDisabledKey() throws {
        // `--trust-model always` makes gpg encrypt to a key you disabled
        // (`gpg --edit-key`, disable), so the lookup has to leave it out.
        let (_, stderr, code) = try homedir.run(
            ["--command-fd", "0", "--edit-key", homedir.fingerprint], input: Data("disable\nquit\n".utf8))
        XCTAssertEqual(code, 0, "gpg disable failed: \(stderr)")
        XCTAssertNil(svc.usableKey(for: homedir.email, in: try localListing(homedir.email), forEncryption: true))
    }

    // MARK: - Pinned key among several for one address

    /// Two keys carrying alice@bank.example, in listing order; Alice's pinned
    /// key is the second. Both are public keys only, so neither is verified:
    /// gpg trusts a key it generates ultimately.
    private func twoKeysForAlice() throws -> (listing: [KeyInfo], other: KeyInfo, pinned: KeyInfo) {
        try addKey(uid: "Mallory <alice@bank.example>")
        try addKey(uid: "Alice <alice@bank.example>")
        let generated = try localListing("alice@bank.example").map(\.fingerprint)
        let (exported, _, _) = try homedir.run(["--export"] + generated)
        _ = try homedir.run(["--batch", "--yes", "--delete-secret-and-public-key"] + generated)
        let (_, importErr, importCode) = try homedir.run(["--batch", "--import"], input: exported)
        XCTAssertEqual(importCode, 0, "Re-import failed: \(importErr)")
        let listing = try localListing("alice@bank.example")
        XCTAssertEqual(listing.map(\.fingerprint), generated)
        XCTAssertFalse(listing.contains { $0.isTrusted(for: "alice@bank.example") })
        return (listing, listing[0], listing[1])
    }

    /// `twoKeysForAlice` with Alice's key, listed second, verified.
    private func twoKeysForAliceHersVerified() throws -> (listing: [KeyInfo], other: KeyInfo, verified: KeyInfo) {
        let (_, other, alice) = try twoKeysForAlice()
        XCTAssertNil(wait { done in svc.lsignKey(fingerprint: alice.fingerprint) { done($0) } })
        let listing = try localListing("alice@bank.example")
        XCTAssertEqual(listing.map(\.fingerprint), [other.fingerprint, alice.fingerprint])
        XCTAssertTrue(listing[1].isTrusted(for: "alice@bank.example"))
        XCTAssertFalse(listing[0].isTrusted(for: "alice@bank.example"))
        return (listing, listing[0], listing[1])
    }

    func testUsableKey_prefersPinnedKeyListedSecond() throws {
        let (listing, other, pinned) = try twoKeysForAlice()
        XCTAssertEqual(svc.usableKey(for: "alice@bank.example", in: listing, pinned: pinned.fingerprint)?.fingerprint,
                       pinned.fingerprint)
        XCTAssertEqual(svc.usableKey(for: "alice@bank.example", in: listing)?.fingerprint, other.fingerprint)
    }

    func testResolveKey_prefersPinnedKey() throws {
        let (_, _, pinned) = try twoKeysForAlice()
        let svc = GPGServiceImpl(gnupgHome: homedir.path, pinnedKeys: ["alice@bank.example": pinned.fingerprint])
        XCTAssertEqual(try svc.resolveKey(email: "Alice@Bank.example")?.fingerprint, pinned.fingerprint)
    }

    func testKeysByAddress_prefersPinnedKeyListedSecond() throws {
        let (listing, other, pinned) = try twoKeysForAlice()
        let byPin = KeyInfo.keysByAddress(listing) { $0 == "alice@bank.example" ? pinned.fingerprint : nil }
        XCTAssertEqual(byPin["alice@bank.example"]?.fingerprint, pinned.fingerprint)
        // No pin, or one for a key no longer in the keyring: the first listed, as before.
        let gone = String(repeating: "A", count: 40)
        for pin in [nil, gone] {
            let chosen = KeyInfo.keysByAddress(listing) { _ in pin }
            XCTAssertEqual(chosen["alice@bank.example"]?.fingerprint, other.fingerprint)
        }
    }

    // MARK: - Verified key among several for one address

    func testUsableKey_prefersVerifiedKeyListedSecond() throws {
        let (listing, other, verified) = try twoKeysForAliceHersVerified()
        let gone = String(repeating: "A", count: 40)
        for pin in [nil, gone] {
            XCTAssertEqual(svc.usableKey(for: "Alice@Bank.example", in: listing, forEncryption: false,
                                         pinned: pin)?.fingerprint, verified.fingerprint)
        }
        // The pin still wins over a verified key.
        XCTAssertEqual(svc.usableKey(for: "alice@bank.example", in: listing, pinned: other.fingerprint)?.fingerprint,
                       other.fingerprint)
    }

    func testResolveKey_prefersVerifiedKey() throws {
        let (_, _, verified) = try twoKeysForAliceHersVerified()
        XCTAssertEqual(try svc.resolveKey(email: "alice@bank.example")?.fingerprint, verified.fingerprint)
    }

    func testKeysByAddress_prefersVerifiedKeyListedSecond() throws {
        let (listing, other, verified) = try twoKeysForAliceHersVerified()
        let gone = String(repeating: "A", count: 40)
        for pin in [nil, gone] {
            let chosen = KeyInfo.keysByAddress(listing) { _ in pin }
            XCTAssertEqual(chosen["alice@bank.example"]?.fingerprint, verified.fingerprint)
            XCTAssertFalse(try XCTUnwrap(chosen["alice@bank.example"]).replacesPin(pin, for: "alice@bank.example"))
        }
        let byPin = KeyInfo.keysByAddress(listing) { _ in other.fingerprint }
        XCTAssertEqual(byPin["alice@bank.example"]?.fingerprint, other.fingerprint)
    }

    /// A user ID verified for another address doesn't count for this one.
    func testPreferring_ignoresVerifiedUIDForOtherAddress() throws {
        let (listing, other, _) = try twoKeysForAlice()
        var second = listing[1]
        second.addressValidity["bob@example.com"] = .full
        XCTAssertEqual(KeyInfo.preferring(nil, for: "alice@bank.example", in: [other, second])?.fingerprint,
                       other.fingerprint)
    }
}

// KeyringFailureTests.swift
// MailGPGTests – the key lists and the lookup when gpg itself fails, through real GPG (MGP-146),
// and what gpg did although it ends with an error (MGP-164).

import XCTest
@testable import MailGPG

final class KeyringFailureTests: XCTestCase {

    private var homedir: TempGPGHomedir!
    private var service: GPGServiceImpl!

    override func setUpWithError() throws {
        try super.setUpWithError()
        homedir = try TempGPGHomedir()
        // No keyservers, and unknown addresses under .invalid, which has no Web Key Directory.
        service = GPGServiceImpl(gnupgHome: homedir.path, pinnedKeys: [:], keyservers: [])
    }

    override func tearDownWithError() throws {
        service = nil
        homedir = nil
        try super.tearDownWithError()
    }

    private typealias Answer = (name: String, fingerprints: [String]?, error: NSError?)

    private func lists() -> [Answer] {
        var answers: [Answer] = []
        func add(_ name: String) -> (Data?, Error?) -> Void {
            { data, error in
                let keys = data.flatMap { try? xpcDecode([KeyInfo].self, from: $0) }
                answers.append((name, keys?.map(\.fingerprint), error as NSError?))
            }
        }
        service.listSecretKeys(reply: add("secret"))
        service.listPublicKeys(reply: add("public"))
        return answers
    }

    private func lookup(_ email: String) -> Answer {
        var answer: Answer = ("lookup", nil, nil)
        let sem = DispatchSemaphore(value: 0)
        service.lookupKey(email: email) { data, _, error in
            let key = data.flatMap { try? xpcDecode(KeyInfo.self, from: $0) }
            answer = ("lookup", key.map { [$0.fingerprint] }, error as NSError?)
            sem.signal()
        }
        sem.wait()
        return answer
    }

    private func write(_ text: String, to file: String) throws {
        try text.write(toFile: homedir.path + "/" + file, atomically: true, encoding: .utf8)
    }

    private func assertFailed(_ answer: Answer, saying words: String, line: UInt = #line) {
        XCTAssertNil(answer.fingerprints, answer.name, line: line)
        XCTAssertEqual(answer.error?.code, GPGXPCError.gpgFailed.rawValue, answer.name, line: line)
        let message = answer.error?.localizedDescription ?? ""
        XCTAssertTrue(message.contains(words), "\(answer.name): \(message)", line: line)
    }

    func testBrokenConfigurationIsAnErrorWithItsReason() throws {
        try write("no-such-option\n", to: "gpg.conf")
        for answer in lists() + [lookup(homedir.email), lookup("nobody@mgp146.invalid")] {
            assertFailed(answer, saying: "GnuPG rejects its configuration. Check ~/.gnupg/gpg.conf.")
            assertFailed(answer, saying: homedir.path + "/gpg.conf:1:")
        }
    }

    func testUnusableTrustDatabaseIsAnErrorWithItsReason() throws {
        try write("x", to: "trustdb.gpg")
        for answer in lists() + [lookup(homedir.email)] {
            assertFailed(answer, saying: "GnuPG could not read your keys.")
            assertFailed(answer, saying: homedir.path + "/trustdb.gpg")
        }
    }

    func testUnreadableKeyringIsAnErrorWithItsReason() throws {
        let keyring = homedir.path + "/pubring.kbx"
        try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: keyring)
        for answer in lists() + [lookup(homedir.email)] { assertFailed(answer, saying: keyring) }
    }

    /// gpg exits with 2 over the second keyring, but reads the first.
    func testKeysListedDespiteAnErrorAreKept() throws {
        try write("keyring /nonexistent/mgp146.kbx\n", to: "gpg.conf")
        XCTAssertEqual(try homedir.run(["--list-keys"]).2, 2)
        for answer in lists() + [lookup(homedir.email)] {
            XCTAssertNil(answer.error, answer.name)
            XCTAssertEqual(answer.fingerprints, [homedir.fingerprint], answer.name)
        }
        XCTAssertTrue(service.searchedKeyring(status: try missingKeyStatus()))
    }

    func testUnknownAddressIsNoError() throws {
        XCTAssertTrue(service.searchedKeyring(status: try missingKeyStatus()))
        let answer = lookup("nobody@mgp146.invalid")
        XCTAssertNil(answer.fingerprints)
        XCTAssertNil(answer.error)
    }

    func testEmptyKeyringIsNoError() throws {
        let (_, stderr, code) = try homedir.run(
            ["--batch", "--yes", "--delete-secret-and-public-key", homedir.fingerprint])
        XCTAssertEqual(code, 0, stderr)
        for answer in lists() {
            XCTAssertNil(answer.error, answer.name)
            XCTAssertEqual(answer.fingerprints, [], answer.name)
        }
        let answer = lookup("nobody@mgp146.invalid")
        XCTAssertNil(answer.fingerprints)
        XCTAssertNil(answer.error)
    }

    // MARK: - Done despite an error (MGP-164)

    private let bobsAddress = "bob@mgp164.invalid"

    /// Bob's public key, made in his own keyring. Its second user ID is `bob2@mgp164.invalid`.
    private func bobsKey() throws -> (data: Data, fingerprint: String) {
        let bob = try TempGPGHomedir()
        let unattended = ["--batch", "--pinentry-mode", "loopback", "--passphrase", ""]
        for command in [["--quick-gen-key", "Bob <\(bobsAddress)>", "ed25519", "sign", "never"],
                        ["--quick-add-uid", bobsAddress, "Bob <bob2@mgp164.invalid>"]] {
            let (_, stderr, code) = try bob.run(unattended + command)
            XCTAssertEqual(code, 0, stderr)
        }
        let (listing, _, _) = try bob.run(["--list-keys", "--with-colons", bobsAddress])
        let fingerprint = try XCTUnwrap(service.parseColonOutput(String(gpgOutput: listing), wantSecretKeys: false).first)
            .fingerprint
        return (try bob.run(["--armor", "--export", fingerprint]).0, fingerprint)
    }

    /// Imports Bob's key, all of it or only the user ID for `address`, with gpg itself.
    private func addBobsKey(only address: String? = nil) throws -> (data: Data, fingerprint: String) {
        let bob = try bobsKey()
        let filter = address.map { ["--import-filter", "keep-uid=mbox = \($0)"] } ?? []
        let (_, stderr, code) = try homedir.run(["--batch"] + filter + ["--import"], input: bob.data)
        XCTAssertEqual(code, 0, stderr)
        return bob
    }

    private func breakSecondKeyring() throws {
        try write("keyring /nonexistent/mgp164.kbx\n", to: "gpg.conf")
        XCTAssertEqual(try homedir.run(["--list-keys"]).2, 2)
    }

    private func bobInKeyring() throws -> KeyInfo? { try service.resolveKey(email: bobsAddress) }

    private func lsign(_ fingerprint: String) -> Error? {
        var result: Error?
        service.lsignKeyAndWait(fingerprint: fingerprint) { result = $0 }
        return result
    }

    private func delete(_ fingerprint: String) -> Error? {
        var result: Error?
        service.deleteKey(fingerprint: fingerprint) { result = $0 }
        return result
    }

    func testPreviewAndImportDespiteAnError() throws {
        let bob = try bobsKey()
        try breakSecondKeyring()

        var preview: (data: Data?, error: Error?)
        service.previewKey(keyData: bob.data) { preview = ($0, $1) }
        XCTAssertNil(preview.error)
        XCTAssertEqual(try xpcDecode(KeyImportPreview.self, from: XCTUnwrap(preview.data)).key.fingerprint, bob.fingerprint)

        var imported: (data: Data?, error: Error?)
        service.importKey(keyData: bob.data, fingerprint: bob.fingerprint) { imported = ($0, $1) }
        XCTAssertNil(imported.error)
        XCTAssertEqual(try xpcDecode(KeyInfo.self, from: XCTUnwrap(imported.data)).fingerprint, bob.fingerprint)
        XCTAssertEqual(try bobInKeyring()?.fingerprint, bob.fingerprint)
    }

    func testAutocryptImportDespiteAnError() throws {
        let bob = try bobsKey()
        try breakSecondKeyring()
        var result: (data: Data?, changed: Bool, error: Error?) = (nil, false, nil)
        service.importAutocryptKey(keyData: bob.data, addr: bobsAddress) { result = ($0, $1, $2) }
        XCTAssertNil(result.error)
        XCTAssertTrue(result.changed)
        XCTAssertEqual(try bobInKeyring()?.emails, [bobsAddress])
    }

    func testImportThatFailsIsAnError() throws {
        let bob = try bobsKey()
        try breakSecondKeyring()
        // gpg reads the keyring here but can't lock or write it.
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: homedir.path)
        var result: (data: Data?, error: Error?)
        service.importKey(keyData: bob.data, fingerprint: bob.fingerprint) { result = ($0, $1) }
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: homedir.path)
        XCTAssertNil(result.data)
        let message = try XCTUnwrap(result.error).localizedDescription
        XCTAssertTrue(message.contains("gpg import failed"), message)
        XCTAssertNil(try bobInKeyring())
    }

    func testVerifyDespiteAnError() throws {
        let bob = try addBobsKey()
        try breakSecondKeyring()
        XCTAssertNil(lsign(bob.fingerprint))
        XCTAssertEqual(try bobInKeyring()?.isVerified, true)
    }

    /// Also when an earlier signature covers only one of the two user IDs.
    func testVerificationThatFailsIsAnError() throws {
        let bob = try addBobsKey(only: bobsAddress)
        XCTAssertNil(lsign(bob.fingerprint))
        let (_, stderr, code) = try homedir.run(["--batch", "--import"], input: bob.data)
        XCTAssertEqual(code, 0, stderr)
        try breakSecondKeyring()
        // Without its secret half your key can't sign.
        try FileManager.default.removeItem(atPath: homedir.path + "/private-keys-v1.d")

        XCTAssertEqual(lsign(bob.fingerprint)?.localizedDescription, "You have no secret key that can sign. "
            + "To verify someone's key, you need a key of your own that is not expired or revoked.")
        XCTAssertEqual(try bobInKeyring()?.locallyVerified, [bobsAddress])
    }

    func testUnknownVerificationFailureShowsGpgsWords() throws {
        let message = try XCTUnwrap(verificationFailure(answering: nil))
        XCTAssertTrue(message.hasPrefix("gpg lsign-key failed: gpg: "), message)
        XCTAssertNotNil(lsign(String(repeating: "0", count: 40)), "A key that is not here")
    }

    /// The error of verifying Bob's key with a key of your own whose prompt gets
    /// `answer`, or has no pinentry.
    private func verificationFailure(answering answer: String?) throws -> String? {
        let bob = try addBobsKey()
        try write("default-key \(try homedir.addProtectedKey())\n", to: "gpg.conf")
        try homedir.usePinentry(answering: answer)
        let error = lsign(bob.fingerprint)
        XCTAssertEqual(try bobInKeyring()?.isVerified, false)
        return error?.localizedDescription
    }

    func testVerifyingWithAClosedPrompt() throws {
        XCTAssertEqual(try verificationFailure(answering: TempGPGHomedir.promptClosed),
                       "The passphrase prompt was cancelled. Verify the key again to be asked again.")
    }

    func testVerifyingWithAWrongPassphrase() throws {
        XCTAssertEqual(try verificationFailure(answering: TempGPGHomedir.wrongPassphrase),
                       "The passphrase was wrong. Verify the key again to be asked again.")
    }

    /// gpg signs nothing on an expired key and still exits 0.
    func testVerifyingAnExpiredKeyIsAnError() throws {
        let (_, stderr, code) = try homedir.run(
            ["--batch", "--faked-system-time", "20200101T000000!", "--pinentry-mode", "loopback", "--passphrase", "",
             "--quick-gen-key", "Carol <carol@example.net>", "ed25519", "sign", "30d"])
        XCTAssertEqual(code, 0, stderr)
        let listing = String(gpgOutput: try homedir.run(["--with-colons", "--list-keys", "carol@example.net"]).0)
        let carol = try XCTUnwrap(listing.components(separatedBy: "\n").first { $0.hasPrefix("fpr:") })
            .components(separatedBy: ":")[9]

        let message = try XCTUnwrap(lsign(carol)).localizedDescription
        XCTAssertTrue(message.contains("has expired"), message)
    }

    func testOwnKeysFoundDespiteAnError() throws {
        try breakSecondKeyring()
        XCTAssertEqual(service.ownKeyIDs(), [String(homedir.fingerprint.suffix(16))])
    }

    func testSignerDetailsDespiteAnError() throws {
        try breakSecondKeyring()
        let signer = Signer(email: homedir.email, fingerprint: homedir.fingerprint, trustLevel: .unknown)
        guard case .signed(let signers) = service.enrichFromKeyring(.signed(signers: [signer])) else {
            return XCTFail("Still a signed message")
        }
        XCTAssertEqual(signers.map(\.emails), [[homedir.email]])
        XCTAssertEqual(signers.map(\.trustLevel), [.ultimate])
    }

    func testDeleteDespiteAnError() throws {
        let bob = try addBobsKey()
        try breakSecondKeyring()
        XCTAssertNil(delete(bob.fingerprint))
        XCTAssertNil(try bobInKeyring())
        XCTAssertNotNil(delete(bob.fingerprint), "It is gone already")
        XCTAssertEqual(delete(homedir.fingerprint)?.localizedDescription, GPGXPCError.ownKeyNotDeletedMessage)
    }

    func testDeletionThatFailsIsAnError() throws {
        let bob = try addBobsKey()
        try breakSecondKeyring()
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: homedir.path)
        let error = delete(bob.fingerprint)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: homedir.path)
        XCTAssertNotNil(error)
        XCTAssertEqual(try bobInKeyring()?.fingerprint, bob.fingerprint)
    }

    func testAutocryptExportDespiteAnError() throws {
        try breakSecondKeyring()
        func export(_ fingerprint: String, _ address: String) -> (data: Data?, error: Error?) {
            var result: (data: Data?, error: Error?)
            service.exportAutocryptKey(fingerprint: fingerprint, addr: address) { result = ($0, $1) }
            return result
        }
        let exported = export(homedir.fingerprint, homedir.email)
        XCTAssertNil(exported.error)
        XCTAssertEqual(exported.data?.isEmpty, false)
        XCTAssertNotNil(export(homedir.fingerprint, bobsAddress).error, "No such address on the key")
        XCTAssertNotNil(export(String(repeating: "0", count: 40), homedir.email).error, "No such key")
    }

    func testKeyserverLookupsDespiteAnError() throws {
        let bob = try bobsKey()
        let keyserver = try LocalKeyserver(armoredKey: String(gpgOutput: bob.data))
        try breakSecondKeyring()
        let online = GPGServiceImpl(gnupgHome: homedir.path, pinnedKeys: [:], keyservers: [keyserver.url])

        XCTAssertEqual(try online.resolveKey(email: bobsAddress)?.fingerprint, bob.fingerprint)
        XCTAssertNil(delete(bob.fingerprint))
        var fetched: (data: Data?, error: Error?)
        let sem = DispatchSemaphore(value: 0)
        online.fetchKey(keyID: bob.fingerprint) {
            fetched = ($0, $1)
            sem.signal()
        }
        sem.wait()
        XCTAssertNil(fetched.error)
        XCTAssertEqual(try xpcDecode(KeyInfo.self, from: XCTUnwrap(fetched.data)).fingerprint, bob.fingerprint)
    }

    func testTrustSetDespiteAnError() throws {
        let bob = try addBobsKey()
        try breakSecondKeyring()
        var error: Error?
        service.setTrust(fingerprint: bob.fingerprint, level: TrustLevel.full.rawValue) { error = $0 }
        XCTAssertNil(error)
        XCTAssertEqual(try bobInKeyring()?.trustLevel, .full)

        // gpg can't write its trust database here.
        let database = homedir.path + "/trustdb.gpg"
        try FileManager.default.setAttributes([.posixPermissions: 0o400], ofItemAtPath: database)
        service.setTrust(fingerprint: bob.fingerprint, level: TrustLevel.marginal.rawValue) { error = $0 }
        XCTAssertNotNil(error)
        XCTAssertEqual(try bobInKeyring()?.trustLevel, .full)
    }

    private func missingKeyStatus() throws -> String {
        try service.gpgWithStatus(["--list-keys", "--with-colons", "--", "nobody@mgp146.invalid"]).status
    }
}

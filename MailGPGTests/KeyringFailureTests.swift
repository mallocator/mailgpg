// KeyringFailureTests.swift
// MailGPGTests – the key lists and the lookup when gpg itself fails, through real GPG (MGP-146).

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
        service.lookupKey(email: email) { data, _, error in
            let key = data.flatMap { try? xpcDecode(KeyInfo.self, from: $0) }
            answer = ("lookup", key.map { [$0.fingerprint] }, error as NSError?)
        }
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

    private func missingKeyStatus() throws -> String {
        try service.gpgWithStatus(["--list-keys", "--with-colons", "--", "nobody@mgp146.invalid"]).status
    }
}

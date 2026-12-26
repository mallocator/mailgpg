// PasswordMessageTests.swift
// MailGPGTests – why a message encrypted with a password (`gpg -c`) could not
// be decrypted.

import XCTest
@testable import MailGPG

final class PasswordMessageTests: XCTestCase {

    private static let cancelled = "The password prompt was cancelled. Open the message again to be asked again."
    private static let wrong = "The password was wrong. Open the message again to be asked again."
    private static let damaged = "The encrypted data is damaged or incomplete. Ask the sender to send it again."
    private static let cancel = "ERR 83886179 Operation cancelled <Pinentry>"

    private var homedir: TempGPGHomedir!
    private var svc: GPGServiceImpl!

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

    // MARK: - Real gpg

    /// A mail encrypted with the password "secret", and to `recipient` if given.
    private func passwordMessage(alsoTo recipient: TempGPGHomedir? = nil) throws -> String {
        let to = recipient.map { ["--encrypt", "--trust-model", "always", "--recipient", $0.fingerprint] } ?? []
        let (armor, stderr, code) = try (recipient ?? homedir).run(
            ["--batch", "--pinentry-mode", "loopback", "--passphrase", "secret", "--compress-algo", "none",
             "--armor", "--symmetric"] + to,
            input: Data(String(repeating: "Hello with a password.\n", count: 100).utf8))
        XCTAssertEqual(code, 0, stderr)
        return "From: a@example.com\nContent-Type: text/plain\n\n" + (try XCTUnwrap(String(data: armor, encoding: .utf8)))
    }

    private func decrypt(_ message: String) -> (text: String?, reason: String?) {
        var result: (text: String?, reason: String?)
        let sem = DispatchSemaphore(value: 0)
        svc.decrypt(data: Data(message.utf8)) { data, _, error in
            result = (data.flatMap { String(data: $0, encoding: .utf8) }, error?.localizedDescription)
            sem.signal()
        }
        sem.wait()
        return result
    }

    private func assertFailure(of message: String, answering answer: String?, says reason: String,
                               line: UInt = #line) throws {
        try homedir.usePinentry(answering: answer)
        let result = decrypt(message)
        XCTAssertNil(result.text, line: line)
        XCTAssertEqual(result.reason, reason, line: line)
    }

    func testRightPassword_showsTheText() throws {
        let message = try passwordMessage()
        try homedir.usePinentry(answering: "D secret\\nOK")
        let result = decrypt(message)
        XCTAssertNil(result.reason)
        XCTAssertTrue(try XCTUnwrap(result.text).contains("Hello with a password."))
    }

    func testClosedPrompt() throws {
        try assertFailure(of: passwordMessage(), answering: Self.cancel, says: Self.cancelled)
    }

    func testWrongPassword() throws {
        try assertFailure(of: passwordMessage(), answering: "D wrong\\nOK", says: Self.wrong)
    }

    /// gpg writes CANCELED_BY_USER for this too.
    func testMissingPinentry() throws {
        try assertFailure(of: passwordMessage(), answering: nil,
                          says: "GnuPG could not ask for the password, because it found no pinentry. "
                              + "MailGPG's diagnostics show how to set it up.")
    }

    func testDamagedData_withTheRightPassword() throws {
        var lines = try passwordMessage().components(separatedBy: "\n")
        // Without the armour's checksum, gpg reads on until the damaged part.
        lines.removeAll { $0.hasPrefix("=") }
        let begin = try XCTUnwrap(lines.firstIndex { $0.hasPrefix("-----BEGIN") })
        lines[begin + 20] = String(repeating: "A", count: lines[begin + 20].count)
        try assertFailure(of: lines.joined(separator: "\n"), answering: "D secret\\nOK", says: Self.damaged)
    }

    /// Encrypted with a password and to someone else's key: both ways failed.
    func testPasswordAndMissingKey_saysBoth() throws {
        let stranger = try TempGPGHomedir()
        let message = try passwordMessage(alsoTo: stranger)
        for (answer, reason) in [(Self.cancel, Self.cancelled), ("D wrong\\nOK", Self.wrong)] {
            try homedir.usePinentry(answering: answer)
            let shown = try XCTUnwrap(decrypt(message).reason)
            XCTAssertTrue(shown.hasPrefix("None of your secret keys can decrypt it. It was encrypted for: "), shown)
            XCTAssertTrue(shown.hasSuffix(". " + reason), shown)
        }
    }

    // MARK: - From the status lines alone

    /// The error of a key the user has decides, also after a closed password prompt.
    func testKeyError_beatsThePassword() {
        XCTAssertEqual(svc.decryptionFailure(status: """
            [GNUPG:] NEED_PASSPHRASE_SYM 9 3 8
            [GNUPG:] CANCELED_BY_USER
            [GNUPG:] NO_SECKEY 1111222233334444
            [GNUPG:] ERROR pkdecrypt_failed 67108875
            [GNUPG:] DECRYPTION_FAILED
            """), "The passphrase was wrong. Open the message again to be asked again.")
    }

    /// The prompt was closed, but the user's key opened the mail: the data is
    /// what failed.
    func testDamagedData_openedWithAKeyAfterAClosedPrompt() {
        XCTAssertEqual(svc.decryptionFailure(status: """
            [GNUPG:] ENC_TO 1111222233334444 18 0
            [GNUPG:] NEED_PASSPHRASE_SYM 9 3 8
            [GNUPG:] CANCELED_BY_USER
            [GNUPG:] DECRYPTION_KEY AAAA1111222233334444 BBBB u
            [GNUPG:] BEGIN_DECRYPTION
            [GNUPG:] ERROR aead_checktag 16777226
            [GNUPG:] BADMDC
            [GNUPG:] DECRYPTION_FAILED
            """), Self.damaged)
    }
}

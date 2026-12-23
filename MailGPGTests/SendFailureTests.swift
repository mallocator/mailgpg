// SendFailureTests.swift
// MailGPGTests – what a failed sign or encrypt tells the user.

import XCTest
@testable import MailGPG

final class SendFailureTests: XCTestCase {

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

    /// The error of a send that must fail without handing out a message.
    private func failure(line: UInt = #line, of send: (@escaping (Data?, Error?) -> Void) -> Void) throws -> String {
        var result: (data: Data?, error: Error?)
        let sem = DispatchSemaphore(value: 0)
        send { data, error in
            result = (data, error)
            sem.signal()
        }
        sem.wait()
        XCTAssertNil(result.data, "a failed send must return no message", line: line)
        let error = try XCTUnwrap(result.error as NSError?, line: line)
        XCTAssertEqual(error.code, GPGXPCError.gpgFailed.rawValue, line: line)
        return error.localizedDescription
    }

    private func signFailure(_ signer: String, line: UInt = #line) throws -> String {
        try failure(line: line) {
            svc.sign(data: GPGCryptoTests.testMessage, signerKeyID: signer, reply: $0)
        }
    }

    private func signAndEncryptFailure(_ signer: String, to recipient: String, line: UInt = #line) throws -> String {
        try failure(line: line) {
            svc.signAndEncrypt(data: GPGCryptoTests.testMessage, signerKeyID: signer,
                               recipientFingerprints: [recipient], hiddenRecipientFingerprints: [], reply: $0)
        }
    }

    private func encryptFailure(to recipient: String, line: UInt = #line) throws -> String {
        try failure(line: line) {
            svc.encrypt(data: GPGCryptoTests.testMessage, recipientFingerprints: [recipient],
                        hiddenRecipientFingerprints: [], reply: $0)
        }
    }

    /// Adds a key with a passphrase and returns its fingerprint.
    private func addProtectedKey() throws -> String {
        let (_, stderr, code) = try homedir.run(
            ["--batch", "--pinentry-mode", "loopback", "--passphrase", "secret", "--status-fd", "2",
             "--quick-gen-key", "protected@example.com"])
        XCTAssertEqual(code, 0, stderr)
        let created = try XCTUnwrap(stderr.components(separatedBy: "\n").first { $0.contains("KEY_CREATED") })
        return try XCTUnwrap(created.components(separatedBy: " ").last)
    }

    /// Makes gpg-agent ask a pinentry that answers GETPIN with `answer`, or
    /// one that doesn't exist. The restart also forgets cached passphrases.
    private func usePinentry(answering answer: String?) throws {
        let pinentry = homedir.path + "/pinentry"
        if let answer {
            try """
                #!/bin/sh
                echo OK
                while read -r command rest; do
                    case "$command" in
                        GETPIN) printf '\(answer)\\n' ;;
                        BYE) echo OK; exit 0 ;;
                        *) echo OK ;;
                    esac
                done

                """.write(toFile: pinentry, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: pinentry)
        }
        try "pinentry-program \(pinentry)\n".write(
            toFile: homedir.path + "/gpg-agent.conf", atomically: true, encoding: .utf8)
        let gpgconf = URL(fileURLWithPath: try GPGLocator.locate())
            .deletingLastPathComponent().appendingPathComponent("gpgconf").path
        XCTAssertEqual(try svc.run(gpgconf, args: ["--kill", "gpg-agent"]).exitCode, 0)
    }

    private func assertBothSigningSends(_ signer: String, say reason: String, line: UInt = #line) throws {
        XCTAssertEqual(try signFailure(signer, line: line), reason, line: line)
        XCTAssertEqual(try signAndEncryptFailure(signer, to: homedir.fingerprint, line: line), reason, line: line)
    }

    func testCancelledPrompt() throws {
        let signer = try addProtectedKey()
        try usePinentry(answering: "ERR 83886179 Operation cancelled <Pinentry>")
        try assertBothSigningSends(
            signer, say: "The passphrase prompt was cancelled. Send the message again to be asked again.")
    }

    func testWrongPassphrase() throws {
        let signer = try addProtectedKey()
        try usePinentry(answering: "D wrong\\nOK")
        try assertBothSigningSends(
            signer, say: "The passphrase was wrong. Send the message again to be asked again.")
    }

    func testMissingPinentry() throws {
        let signer = try addProtectedKey()
        try usePinentry(answering: nil)
        try assertBothSigningSends(
            signer, say: "GnuPG could not ask for your passphrase, because it found no pinentry. "
                + "MailGPG's diagnostics show how to set it up.")
    }

    func testUnusableOwnKey_keepsTheSmartcardAdvice() throws {
        try assertBothSigningSends(
            String(repeating: "AB", count: 20), say: "Cannot sign: the secret key is not accessible. "
                + "If your key is on a YubiKey or smartcard, make sure it is inserted.")
    }

    func testUnusableRecipientKey_isNamed() throws {
        let missing = String(repeating: "AB", count: 20)
        let reason = "Cannot encrypt to the key \(missing). It is missing, revoked or expired, "
            + "or has no part that can encrypt."
        XCTAssertEqual(try encryptFailure(to: missing), reason)
        XCTAssertEqual(try signAndEncryptFailure(homedir.fingerprint, to: missing), reason)
    }

    func testBrokenConfiguration() throws {
        try "nonsense\n".write(toFile: homedir.path + "/gpg.conf", atomically: true, encoding: .utf8)
        XCTAssertEqual(try encryptFailure(to: homedir.fingerprint),
                       "GnuPG rejects its configuration. Check ~/.gnupg/gpg.conf.")
    }

    // MARK: - From the status lines alone

    /// gpg's words come in the user's language, and none of them decide.
    func testTheReasonIgnoresGpgsWords() {
        let reason = svc.sendFailure(status: "[GNUPG:] FAILURE sign 83886179\n",
                                     stderr: "gpg: unusable public key, unbrauchbar", exitCode: 2)
        XCTAssertTrue(reason.hasPrefix("The passphrase prompt was cancelled."), reason)
    }

    func testUnknownFailure_showsGpgsCodeAndWords() {
        let reason = svc.sendFailure(status: "[GNUPG:] FAILURE sign-encrypt 100663404\n",
                                     stderr: "gpg: signing failed: Card error\n", exitCode: 2)
        XCTAssertEqual(reason, "GnuPG could not sign or encrypt the message (GnuPG error 108). "
            + "It says: gpg: signing failed: Card error")
    }

    func testFailureWithoutStatusLines_showsTheExitCode() {
        XCTAssertEqual(svc.sendFailure(status: "", stderr: "", exitCode: 2),
                       "GnuPG could not sign or encrypt the message (exit code 2).")
    }
}

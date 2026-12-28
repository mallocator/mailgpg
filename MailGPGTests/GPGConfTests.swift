// GPGConfTests.swift
// MailGPGTests – options in the user's gpg.conf that must not change outgoing mail.

import XCTest
@testable import MailGPG

final class GPGConfTests: XCTestCase {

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

    // MARK: - Helpers

    private static let anonymous = "0000000000000000"

    private func output(line: UInt = #line, of send: (@escaping (Data?, Error?) -> Void) -> Void) throws -> Data {
        var result: (data: Data?, error: Error?)
        let sem = DispatchSemaphore(value: 0)
        send { data, error in
            result = (data, error)
            sem.signal()
        }
        sem.wait()
        XCTAssertNil(result.error, line: line)
        return try XCTUnwrap(result.data, line: line)
    }

    /// What `encrypt` and `signAndEncrypt` make of `message` with `conf` as
    /// gpg.conf. The file is gone again afterwards, so it can't change how the
    /// test reads the result.
    private func encrypted(_ message: Data = GPGCryptoTests.testMessage, conf: String,
                           to visible: [String], hidden: [String] = [],
                           line: UInt = #line) throws -> [(name: String, payload: Data)] {
        let path = homedir.path + "/gpg.conf"
        try conf.write(toFile: path, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(atPath: path) }
        let encrypted = try output(line: line) {
            svc.encrypt(data: message, recipientFingerprints: visible,
                        hiddenRecipientFingerprints: hidden, reply: $0)
        }
        let signed = try output(line: line) {
            svc.signAndEncrypt(data: message, signerKeyID: homedir.fingerprint, recipientFingerprints: visible,
                               hiddenRecipientFingerprints: hidden, reply: $0)
        }
        return [("encrypt", svc.extractPGPPayload(from: encrypted)),
                ("signAndEncrypt", svc.extractPGPPayload(from: signed))]
    }

    /// The key IDs anyone can read in the message, one per recipient.
    private func keyIDs(in payload: Data) throws -> [String] {
        let (packets, _, _) = try homedir.run(["--batch", "--list-packets"], input: payload)
        return try XCTUnwrap(String(data: packets, encoding: .utf8)).components(separatedBy: "\n")
            .filter { $0.hasPrefix(":pubkey enc packet:") }
            .compactMap { $0.components(separatedBy: "keyid ").last }
    }

    private func assertKeyIDs(_ expected: [String], conf: String, to visible: [String], hidden: [String] = [],
                              line: UInt = #line) throws {
        for (name, payload) in try encrypted(conf: conf, to: visible, hidden: hidden, line: line) {
            XCTAssertEqual(try keyIDs(in: payload).sorted(), expected.sorted(), "\(name) with \(conf)", line: line)
        }
    }

    // MARK: - Extra recipients

    func testEncryptTo_aBccRecipientStaysHidden() throws {
        let bcc = try homedir.addProtectedKey()
        try assertKeyIDs([homedir.subkeyID(), Self.anonymous], conf: "encrypt-to \(bcc)\n",
                         to: [homedir.fingerprint], hidden: [bcc])
    }

    func testEncryptTo_aMissingKeyDoesNotStopTheSend() throws {
        let missing = String(repeating: "AB", count: 20)
        for option in ["encrypt-to", "hidden-encrypt-to"] {
            try assertKeyIDs([homedir.subkeyID()], conf: "\(option) \(missing)\n", to: [homedir.fingerprint])
        }
    }

    func testNoOptionAddsARecipient() throws {
        let other = try homedir.addProtectedKey()
        for conf in ["encrypt-to \(other)\n", "hidden-encrypt-to \(other)\n",
                     "default-key \(other)\nencrypt-to-default-key\n"] {
            try assertKeyIDs([homedir.subkeyID()], conf: conf, to: [homedir.fingerprint])
        }
    }

    /// The default key can be a Bcc recipient too, and the To line can name
    /// people whose secret key isn't here.
    func testEncryptToDefaultKey_aBccRecipientStaysHidden() throws {
        let bcc = try homedir.addProtectedKey()
        let stranger = try TempGPGHomedir()
        let (key, _, _) = try stranger.run(["--export", stranger.fingerprint])
        let (_, stderr, code) = try homedir.run(["--batch", "--import"], input: key)
        XCTAssertEqual(code, 0, stderr)
        let visible = [homedir.fingerprint, stranger.fingerprint]
        for recipients in [visible, visible.reversed()] {
            try assertKeyIDs([homedir.subkeyID(), stranger.subkeyID(), Self.anonymous],
                             conf: "default-key \(bcc)\nencrypt-to-default-key\n",
                             to: recipients, hidden: [bcc])
        }
    }

    // MARK: - textmode

    func testTextmode_encryptionKeepsLineEndings() throws {
        let message = Data("From: a@example.com\r\nContent-Type: text/plain\r\n\r\nline1\nline2\r\nline3".utf8)
        let (headers, body) = svc.splitMessage(message)
        let inner = svc.buildInnerMIMEEntity(rawHeaders: headers, body: body)
        XCTAssertNotNil(inner.range(of: Data("line1\nline2\r\nline3".utf8)))
        for (name, payload) in try encrypted(message, conf: "textmode\n", to: [homedir.fingerprint]) {
            let (plain, stderr, code) = try homedir.run(["--batch", "--decrypt"], input: payload)
            XCTAssertEqual(code, 0, stderr)
            XCTAssertEqual(plain, inner, name)
        }
    }

    func testTextmode_signatureStaysBinary() throws {
        try "textmode\n".write(toFile: homedir.path + "/gpg.conf", atomically: true, encoding: .utf8)
        let signed = try output {
            svc.sign(data: GPGCryptoTests.testMessage, signerKeyID: homedir.fingerprint, reply: $0)
        }
        let start = try XCTUnwrap(signed.range(of: Data("-----BEGIN PGP SIGNATURE-----".utf8)))
        let (packets, _, _) = try homedir.run(["--batch", "--list-packets"], input: signed[start.lowerBound...])
        let listing = try XCTUnwrap(String(data: packets, encoding: .utf8))
        XCTAssertTrue(listing.contains("sigclass 0x00"), listing)
    }
}

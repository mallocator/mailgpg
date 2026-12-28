// NonUTF8KeyTests.swift
// MailGPGTests – keys whose user ID is Latin-1. gpg writes those bytes as they
// are into its listings, its status file and stderr (MGP-83).

import XCTest
@testable import MailGPG

final class NonUTF8KeyTests: XCTestCase {

    private var homedir: TempGPGHomedir!
    private var svc: GPGServiceImpl!
    private let mail = Data("Hello, MailGPG!".utf8)

    override func setUpWithError() throws {
        try super.setUpWithError()
        homedir = try TempGPGHomedir()
        svc = GPGServiceImpl(gnupgHome: homedir.path, keyservers: [])
    }

    override func tearDownWithError() throws {
        homedir = nil
        svc = nil
        try super.tearDownWithError()
    }

    // MARK: - Helpers

    /// Adds a signing key for `name <email>`, both written as Latin-1, and
    /// returns its fingerprint. A batch file, since Process arguments are UTF-8.
    private func addLatin1Key(name: String = "Jürgen", email: String = "juergen@example.com") throws -> String {
        let batch = """
            Key-Type: eddsa
            Key-Curve: ed25519
            Key-Usage: sign
            Name-Real: \(name)
            Name-Email: \(email)
            Expire-Date: 0
            %no-protection
            %commit

            """
        let url = URL(fileURLWithPath: homedir.path).appendingPathComponent("latin1.batch")
        try XCTUnwrap(batch.data(using: .isoLatin1)).write(to: url)
        let (out, _, code) = try homedir.run(["--batch", "--status-fd", "1", "--gen-key", url.path])
        XCTAssertEqual(code, 0, "Key generation failed")
        let created = try XCTUnwrap(String(data: out, encoding: .utf8)).split(separator: "\n")
            .first { $0.hasPrefix("[GNUPG:] KEY_CREATED ") }
        let fingerprint = String(try XCTUnwrap(created).split(separator: " ")[3])

        let (listing, _, _) = try homedir.run(["--list-keys", "--with-colons", fingerprint])
        XCTAssertNil(String(data: listing, encoding: .utf8), "The user ID must not be valid UTF-8")
        return fingerprint
    }

    private func keys(_ list: (@escaping (Data?, Error?) -> Void) -> Void) throws -> [KeyInfo] {
        var result: Data?
        list { data, error in
            XCTAssertNil(error)
            result = data
        }
        return try xpcDecode([KeyInfo].self, from: XCTUnwrap(result))
    }

    private func sign(by fingerprint: String, _ options: [String] = []) throws -> Data {
        let (signature, _, code) = try homedir.run(
            ["--detach-sign", "--armor", "--batch", "--local-user", fingerprint] + options, input: mail)
        XCTAssertEqual(code, 0, "Signing failed")
        return signature
    }

    private func verify(_ data: Data, _ signature: Data) throws -> SecurityStatus {
        var result: Data?
        svc.verify(data: data, signature: signature) { status, error in
            XCTAssertNil(error)
            result = status
        }
        return try xpcDecode(SecurityStatus.self, from: XCTUnwrap(result))
    }

    private func assertInvalid(_ status: SecurityStatus, _ expected: String, line: UInt = #line) {
        guard case .signatureInvalid(let reason, _) = status else {
            return XCTFail("Expected .signatureInvalid, got \(status)", line: line)
        }
        XCTAssertTrue(reason.contains(expected), reason, line: line)
    }

    // MARK: - Listing and lookup

    func testListsAndLookupsFindEveryKey() throws {
        let latin1 = try addLatin1Key()
        let expected = [homedir.email: homedir.fingerprint, "juergen@example.com": latin1]

        for listed in [try keys(svc.listPublicKeys), try keys(svc.listSecretKeys)] {
            XCTAssertEqual(Dictionary(uniqueKeysWithValues: listed.map { ($0.email, $0.fingerprint) }), expected)
        }
        for (email, fingerprint) in expected {
            XCTAssertEqual(try svc.resolveKey(email: email)?.fingerprint, fingerprint)
        }
        XCTAssertTrue(svc.ownKeyIDs().contains(String(latin1.suffix(16))))
    }

    // MARK: - Signatures

    func testGoodSignatureNamesTheSigner() throws {
        let latin1 = try addLatin1Key()
        guard case .signed(let signers) = try verify(mail, sign(by: latin1)) else {
            return XCTFail("Expected .signed")
        }
        XCTAssertEqual(signers.map(\.email), ["juergen@example.com"])
        XCTAssertTrue(signers[0].hasAddress("juergen@example.com"))
    }

    func testEncryptedAndSignedMailNamesTheSigner() throws {
        let latin1 = try addLatin1Key()
        let message = Data("From: juergen@example.com\nSubject: Test\nContent-Type: text/plain\n\nHello".utf8)
        var encrypted: Data?
        svc.signAndEncryptAndWait(data: message, signerKeyID: latin1, recipientFingerprints: [homedir.fingerprint],
                           hiddenRecipientFingerprints: []) { data, error in
            XCTAssertNil(error)
            encrypted = data
        }
        var result: Data?
        svc.decryptAndWait(data: try XCTUnwrap(encrypted)) { _, status, error in
            XCTAssertNil(error)
            result = status
        }
        guard case .encrypted(let signers) = try xpcDecode(SecurityStatus.self, from: XCTUnwrap(result)) else {
            return XCTFail("Expected .encrypted")
        }
        XCTAssertEqual(signers.map(\.email), ["juergen@example.com"])
        XCTAssertTrue(signers[0].hasAddress("juergen@example.com"))
    }

    func testBadAndExpiredSignaturesKeepTheirReason() throws {
        let latin1 = try addLatin1Key()
        let signature = try sign(by: latin1)
        let shortLived = try sign(by: latin1, ["--default-sig-expire", "seconds=1"])
        assertInvalid(try verify(Data("Goodbye!".utf8), signature), "Bad signature from key")

        XCTAssertEqual(try homedir.run(["--batch", "--quick-set-expire", latin1, "seconds=3"]).2, 0)
        Thread.sleep(forTimeInterval: 2)
        assertInvalid(try verify(mail, shortLived), "The signature itself has expired")
        Thread.sleep(forTimeInterval: 2)
        assertInvalid(try verify(mail, signature), "which has expired")
    }

    func testRevokedKeyKeepsItsReason() throws {
        let latin1 = try addLatin1Key()
        let signature = try sign(by: latin1)
        // gpg's own certificate, its armour line commented out with a colon.
        // It names the user ID, so it is Latin-1 too.
        let cert = try String(contentsOfFile: "\(homedir.path)/openpgp-revocs.d/\(latin1).rev", encoding: .isoLatin1)
            .replacingOccurrences(of: ":-----BEGIN", with: "-----BEGIN")
        XCTAssertEqual(try homedir.run(["--batch", "--import"], input: cert.data(using: .isoLatin1)).2, 0)
        assertInvalid(try verify(mail, signature), "revoked")
    }

    // MARK: - Import

    func testImportsReturnTheKey() throws {
        let latin1 = try addLatin1Key()
        let binary = try homedir.run(["--export", latin1]).0

        let imports: [(@escaping (Data?, Error?) -> Void) -> Void] = [
            { self.svc.importKey(keyData: binary, fingerprint: latin1, reply: $0) },
            { reply in
                self.svc.importAutocryptKey(keyData: binary, addr: "juergen@example.com") { key, _, error in
                    reply(key, error)
                }
            }
        ]
        for runImport in imports {
            XCTAssertEqual(try homedir.run(["--batch", "--yes", "--delete-secret-and-public-key", latin1]).2, 0)
            var result: Data?
            runImport { data, error in
                XCTAssertNil(error)
                result = data
            }
            let key = try xpcDecode(KeyInfo.self, from: XCTUnwrap(result))
            XCTAssertEqual(key.fingerprint, latin1)
            XCTAssertEqual(key.email, "juergen@example.com")
        }
    }

    // MARK: - Undecodable address

    /// `jürgen@` and `jörgen@` in Latin-1 both decode to `j\u{FFFD}rgen@`, and
    /// so does a mail header holding either: the key must match none of them.
    func testUndecodableAddressMatchesNobody() throws {
        let latin1 = try addLatin1Key(name: "Test", email: "jürgen@example.com")
        let decoded = "j\u{FFFD}rgen@example.com"

        let listed = try keys(svc.listPublicKeys)
        let key = try XCTUnwrap(listed.first { $0.fingerprint == latin1 }, "The key must still be listed")
        XCTAssertEqual(key.email, decoded, "Manage Keys shows the address as far as it can be read")
        XCTAssertEqual(key.emails, [])
        XCTAssertEqual(key.addressValidity, [:])
        XCTAssertEqual(key.locallyVerified, [])

        for address in [decoded, "jürgen@example.com"] {
            XCTAssertNil(svc.usableKey(for: address, in: listed), "recipient \(address)")
        }
        let status = try verify(mail, sign(by: latin1))
        guard case .signed = status else { return XCTFail("Expected .signed, got \(status)") }
        for encoding in [String.Encoding.isoLatin1, .utf8] {
            let header = try XCTUnwrap("From: jürgen@example.com\r\n\r\nHello".data(using: encoding))
            assertInvalid(IncomingMessage.checkSignerMatchesSender(status, messageData: header),
                          "does not authenticate the sender")
        }
    }
}

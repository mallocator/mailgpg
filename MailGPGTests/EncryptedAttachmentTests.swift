// EncryptedAttachmentTests.swift
// MailGPGTests – readable mail with an encrypted attachment or a forwarded
// encrypted mail stays as it is; mail that is itself encrypted is decrypted.

import XCTest
@testable import MailGPG

final class EncryptedAttachmentTests: XCTestCase {

    private static let armor = "-----BEGIN PGP MESSAGE-----\n\nhEwD\n-----END PGP MESSAGE-----\n"
    private static let ownText = "Content-Type: text/plain; charset=utf-8\n\nThe file is attached.\n"
    private static let ownHTML = "Content-Type: text/html; charset=utf-8\n\n<p>The file is attached.</p>\n"

    private static func mixed(_ parts: String..., headers: String = "From: a@example.com\nTo: b@example.com\n") -> Data {
        Data((headers + "Content-Type: multipart/mixed; boundary=\"MIXED\"\n\n"
            + parts.map { "--MIXED\n" + $0 }.joined(separator: "\n") + "\n--MIXED--\n").utf8)
    }

    private static func attachment(_ body: String = armor, type: String = "application/octet-stream",
                                   disposition: String = "attachment") -> String {
        "Content-Type: \(type); name=\"report.asc\"\nContent-Disposition: \(disposition); filename=\"report.asc\"\n\n" + body
    }

    /// The parts of PGP/MIME, in the multipart type `type`.
    private static func pgpMIME(_ armor: String, type: String = "multipart/encrypted") -> String {
        "Content-Type: \(type); protocol=\"application/pgp-encrypted\"; boundary=\"ENC\"\n\n"
            + "--ENC\nContent-Type: application/pgp-encrypted\n\nVersion: 1\n"
            + "--ENC\nContent-Type: application/octet-stream; name=\"encrypted.asc\"\n\n\(armor)\n--ENC--\n"
    }

    // MARK: - Left as it is

    /// Each was replaced by the decrypted attachment, and the sender's own text
    /// was gone. Not encrypted means Mail shows the message unchanged.
    func testReadableMail_withAnEncryptedPart_isNotEncrypted() {
        let forwarded = "Content-Type: message/rfc822\n\nFrom: c@example.com\nSubject: Secret\n" + Self.pgpMIME(Self.armor)
        let base64 = "Content-Type: text/plain; name=\"report.asc\"\nContent-Transfer-Encoding: base64\n\n"
            + Data(Self.armor.utf8).base64EncodedString()
        let messages = [
            "text + .asc": Self.mixed(Self.ownText, Self.attachment()),
            "text + text/plain .asc": Self.mixed(Self.ownText, Self.attachment(type: "text/plain")),
            "text + inline text/plain .asc": Self.mixed(
                Self.ownText, Self.attachment(type: "text/plain", disposition: "inline")),
            "text + base64 text/plain .asc": Self.mixed(Self.ownText, base64),
            "text + .asc labelled as PGP/MIME": Self.mixed(
                Self.ownText, Self.attachment(type: "application/pgp-encrypted")),
            ".asc before the text": Self.mixed(Self.attachment(type: "text/plain"), Self.ownText),
            "text + forwarded mail": Self.mixed(Self.ownText, forwarded),
            "forwarded mail alone": Self.mixed(forwarded),
            "HTML + .asc": Self.mixed(Self.ownHTML, Self.attachment())
        ]
        for (name, message) in messages {
            XCTAssertEqual(RawMessage.pgpContent(of: message), .init(isEncrypted: false, isSigned: false), name)
        }
    }

    // MARK: - Decrypted

    func testEncryptedMail_isDecrypted() throws {
        let homedir = try TempGPGHomedir()
        func encrypt(_ text: String) throws -> String {
            let (armor, stderr, code) = try homedir.run(
                ["--armor", "--trust-model", "always", "--encrypt", "--recipient", homedir.fingerprint],
                input: Data(text.utf8))
            XCTAssertEqual(code, 0, "gpg encrypt failed: \(stderr)")
            return try XCTUnwrap(String(data: armor, encoding: .utf8))
        }
        let armor = try encrypt("Secret body")
        let other = try encrypt("Other secret")
        let from = "From: a@example.com\n"
        let html = "Content-Type: text/html; charset=utf-8\n\n<pre>\n\(armor)</pre>\n"
        let messages = [
            "inline": Data((from + "Content-Type: text/plain\n\n" + armor).utf8),
            "inline + .asc": Self.mixed("Content-Type: text/plain\n\n" + armor, Self.attachment(other)),
            "HTML only": Data((from + html).utf8),
            "HTML + text/plain .asc": Self.mixed(Self.attachment(other, type: "text/plain"), html),
            "PGP/MIME": Data((from + Self.pgpMIME(armor)).utf8),
            "PGP/MIME through Exchange": Data((from + Self.pgpMIME(armor, type: "multipart/mixed")).utf8),
            "PGP/MIME + mailing list footer": Self.mixed(Self.pgpMIME(armor), Self.ownText),
            "block in a named part": Self.mixed(Self.attachment(armor, type: "text/plain", disposition: "inline")),
            "no text + .asc": Self.mixed("Content-Type: text/plain\n", Self.attachment(armor)),
            "blank HTML + .asc": Self.mixed(
                "Content-Type: text/html\n\n<div>&nbsp;<br></div>\n", Self.attachment(armor))
        ]
        for (name, message) in messages {
            XCTAssertTrue(RawMessage.pgpContent(of: message).isEncrypted, name)
            var result: (Data?, Data?, Error?)
            GPGServiceImpl(gnupgHome: homedir.path).decrypt(data: message) { result = ($0, $1, $2) }
            XCTAssertNil(result.2, name)
            let shown = result.0.flatMap { String(data: $0, encoding: .utf8) } ?? ""
            XCTAssertTrue(shown.contains("Secret body"), "\(name): \(shown)")
        }
    }
}

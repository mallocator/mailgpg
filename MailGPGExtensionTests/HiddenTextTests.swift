// HiddenTextTests.swift
// MailGPGExtensionTests

import MailKit
import XCTest

/// The banner on a decrypted mail that also has unencrypted text, which Mail
/// doesn't show (MGP-160).
final class HiddenTextTests: XCTestCase {

    private static let notice = "This mail also has unencrypted text that isn't shown. See View > Message > Raw Source."
    private static let armor = "-----BEGIN PGP MESSAGE-----\n\nhQEMA1234\n-----END PGP MESSAGE-----\n"
    private static let pgpMIME = """
        Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="enc"

        --enc
        Content-Type: application/pgp-encrypted

        Version: 1

        --enc
        Content-Type: application/octet-stream; name="encrypted.asc"

        \(armor)
        --enc--

        """

    private func decoded(_ mail: String, plaintext: String = "Subject: Real one\n\nHello\n") throws -> MEDecodedMessage {
        let handler = MessageSecurityHandler(helper: .init(decrypt: { _ in
            (Data(plaintext.utf8), .encrypted(signers: []))
        }, verify: { _, _ in .signed(signers: []) }))
        return try XCTUnwrap(handler.decodedMessage(forMessageData: Data(mail.utf8)))
    }

    private func banner(_ mail: String) throws -> String? {
        try decoded(mail).banner?.title
    }

    private func multipart(_ type: String, _ parts: String...) -> String {
        "Subject: Hi\nContent-Type: multipart/\(type); boundary=\"outer\"\n\n"
            + parts.map { "--outer\n\($0)\n" }.joined() + "--outer--\n"
    }

    func testTextAroundTheBlockGivesTheBanner() throws {
        for body in ["Call me before Friday\n\n" + Self.armor, Self.armor + "\nCall me before Friday\n",
                     Self.armor + "Call me\n" + Self.armor] {
            let message = try decoded("Subject: Hi\n\n" + body)
            XCTAssertEqual(message.banner?.title, Self.notice, body)
            let shown = try XCTUnwrap(message.rawData)
            XCTAssertNil(shown.range(of: Data("Call me".utf8)), "the text itself stays hidden")
        }
    }

    func testBlankLinesGiveNoBanner() throws {
        for body in [Self.armor, "\n \t\n" + Self.armor + "\n\n", Self.armor + "\n" + Self.armor] {
            XCTAssertNil(try banner("Subject: Hi\n\n" + body), body)
            XCTAssertNil(try banner("Subject: Hi\r\n\r\n" + body.replacingOccurrences(of: "\n", with: "\r\n")), body)
        }
    }

    func testEncodedTextGivesTheBanner() throws {
        for (text, title) in [("Call me\n", Self.notice), ("", nil)] {
            let base64 = Data((Self.armor + text).utf8).base64EncodedString(options: .lineLength76Characters)
            XCTAssertEqual(try banner("Subject: Hi\nContent-Transfer-Encoding: base64\n\n\(base64)\n"), title)
        }
    }

    func testOtherPartsWithText() throws {
        let block = "Content-Type: text/plain\n\n" + Self.armor
        let html = "Content-Type: text/html\n\n"
        let footer = "Content-Type: text/plain\n\nTo unsubscribe, write to the list\n"
        let forwarded = "Content-Type: message/rfc822\n\nSubject: Old\n\nOld text\n"
        XCTAssertEqual(try banner(multipart("mixed", block, footer)), Self.notice)
        XCTAssertEqual(try banner(multipart("mixed", Self.pgpMIME, footer)), Self.notice)
        XCTAssertEqual(try banner(multipart("mixed", block, forwarded)), Self.notice)
        XCTAssertEqual(try banner(multipart("alternative", block, html + "<p>Call me</p><pre>\(Self.armor)</pre>")),
                       Self.notice)
        XCTAssertNil(try banner(multipart("alternative", block, html + "<style>p {}</style><pre>\(Self.armor)</pre>")))
        XCTAssertNil(try banner(multipart("mixed", Self.pgpMIME, "Content-Type: text/plain\n\n\n")))
    }

    /// An attachment is a file, not text the sender wrote in the mail.
    func testAttachmentsGiveNoBanner() throws {
        let block = "Content-Type: text/plain\n\n" + Self.armor
        XCTAssertNil(try banner(multipart("mixed", block, "Content-Type: text/plain; name=\"notes.txt\"\n\nNotes\n")))
        XCTAssertNil(try banner(multipart("mixed", block, "Content-Type: image/png\n\nabc\n")))
    }

    func testPGPMIMEGivesNoBanner() throws {
        XCTAssertNil(try banner("Subject: Hi\n" + Self.pgpMIME))
    }

    /// The notice comes first: the sender chose the subject, and a long one
    /// must not push the notice out of sight.
    func testHiddenSubjectAndHiddenTextShowBoth() throws {
        XCTAssertEqual(try banner("Subject: ...\n\nCall me\n\n" + Self.armor),
                       Self.notice + "\n🔒 Subject: Real one")
    }

    /// Our drafts hold nothing but the encrypted part. A mail that has more only
    /// carries a draft's header, and the header must not silence the banner.
    func testDraftHeaderDoesNotSilenceTheBanner() throws {
        let header = "X-Apple-Auto-Saved: 1\n"
        XCTAssertNil(try banner(header + "Subject: Hi\n\n" + Self.armor))
        XCTAssertEqual(try banner(header + "Subject: Hi\n\nCall me\n" + Self.armor), Self.notice)
    }
}

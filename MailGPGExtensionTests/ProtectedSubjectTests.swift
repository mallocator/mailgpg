// ProtectedSubjectTests.swift
// MailGPGExtensionTests

import MailKit
import XCTest

/// The banner with the real subject of a mail that hides it (MGP-170).
final class ProtectedSubjectTests: XCTestCase {

    /// The banner's title for an encrypted mail with the visible subject
    /// `visible`, which decrypts to `plaintext`.
    private func banner(visible: String, plaintext: String) throws -> String? {
        let handler = MessageSecurityHandler(helper: .init(decrypt: { _ in
            (Data(plaintext.utf8), .encrypted(signers: []))
        }))
        let mail = "Subject: \(visible)\n\n-----BEGIN PGP MESSAGE-----\n\nhQEMA1234\n-----END PGP MESSAGE-----\n"
        return try XCTUnwrap(handler.decodedMessage(forMessageData: Data(mail.utf8))).banner?.title
    }

    func testPlaceholderShowsTheRealSubject() throws {
        for placeholder in ["...", "[...]"] {
            XCTAssertEqual(try banner(visible: placeholder, plaintext: "Subject: Real one\n\nHello\n"),
                           "🔒 Subject: Real one", placeholder)
        }
    }

    /// A mailing list's prefix makes the two differ on every mail.
    func testOrdinarySubjectGetsNoBanner() throws {
        for visible in ["Real one", "[list] Real one", "[...] Real one"] {
            XCTAssertNil(try banner(visible: visible, plaintext: "Subject: Real one\n\nHello\n"), visible)
        }
    }

    func testPlaceholderWithoutARealSubjectGetsNoBanner() throws {
        for placeholder in ["...", "[...]"] {
            XCTAssertNil(try banner(visible: placeholder, plaintext: "Content-Type: text/plain\n\nHello\n"),
                         placeholder)
        }
    }
}

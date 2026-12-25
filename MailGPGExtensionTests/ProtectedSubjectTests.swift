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
        }, verify: { _, _ in .signed(signers: []) }))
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

    /// A mail signed first, then encrypted: `wrapper` and `signedPart` are the
    /// subject lines on the multipart/signed and on the part it signs.
    private func signedMail(wrapper: String = "", signedPart: String = "") -> String {
        """
        \(wrapper)Content-Type: multipart/signed; protocol="application/pgp-signature"; boundary="b1"

        --b1
        \(signedPart)Content-Type: text/plain

        Hello
        --b1
        Content-Type: application/pgp-signature

        -----BEGIN PGP SIGNATURE-----

        iQEz1234
        -----END PGP SIGNATURE-----
        --b1--

        """
    }

    func testSubjectOfAMailSignedThenEncrypted() throws {
        let title = "🔒 Subject: Real one"
        XCTAssertEqual(try banner(visible: "...", plaintext: signedMail(signedPart: "Subject: Real one\n")), title)
        XCTAssertEqual(try banner(visible: "...", plaintext: signedMail(wrapper: "Subject: Real one\n")), title)
        XCTAssertEqual(try banner(visible: "...", plaintext: signedMail(wrapper: "Subject: Unsigned\n",
                                                                        signedPart: "Subject: Real one\n")),
                       title, "the signed part's subject wins")
        XCTAssertNil(try banner(visible: "Hi", plaintext: signedMail(signedPart: "Subject: Real one\n")))
        XCTAssertNil(try banner(visible: "...", plaintext: signedMail()))
    }
}

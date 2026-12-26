// EncryptedInsideSignedTests.swift
// MailGPGExtensionTests

import MailKit
import XCTest

/// Mail that was encrypted first, then signed on the outside, while decrypting
/// fails or takes long: like other encrypted mail, it shows the reason and the
/// next look tries again (MGP-194).
final class EncryptedInsideSignedTests: XCTestCase {

    /// Stands in for the helper; `decrypt` fails until `error` is nil, and
    /// waits for `gate` when there is one.
    private final class FakeHelper: @unchecked Sendable {
        var error: NSError?
        var gate: AsyncStream<Void>?
        var signature = SecurityStatus.signed(signers: [])
        private(set) var decrypts = 0
        private(set) var verifies = 0

        init(error: NSError? = nil) { self.error = error }

        var helper: MessageSecurityHandler.Helper {
            MessageSecurityHandler.Helper(
                decrypt: { _ in
                    self.decrypts += 1
                    if let gate = self.gate { for await _ in gate {} }
                    if let error = self.error { throw error }
                    return (Data("Content-Type: text/plain\n\nHello\n".utf8), .encrypted(signers: []))
                },
                verify: { _, _ in
                    self.verifies += 1
                    return self.signature
                })
        }
    }

    private static func signed(_ entity: String) -> Data {
        Data("""
            Subject: Hi
            Content-Type: multipart/signed; boundary="b"; protocol="application/pgp-signature"

            --b
            \(entity)
            --b
            Content-Type: application/pgp-signature

            -----BEGIN PGP SIGNATURE-----

            iQEz
            -----END PGP SIGNATURE-----
            --b--

            """.utf8)
    }

    private static let encryptedInside = signed("""
        Content-Type: multipart/encrypted; boundary="e"; protocol="application/pgp-encrypted"

        --e
        Content-Type: application/pgp-encrypted

        Version: 1
        --e
        Content-Type: application/octet-stream

        -----BEGIN PGP MESSAGE-----

        hQEMA1234
        -----END PGP MESSAGE-----
        --e--
        """)

    private static let cancelled = GPGXPCError.make(.gpgFailed, message: "The prompt was cancelled.")

    private func status(_ decoded: MEDecodedMessage) throws -> SecurityStatus {
        try JSONDecoder().decode(SecurityStatus.self, from: try XCTUnwrap(decoded.context))
    }

    private func text(_ decoded: MEDecodedMessage) throws -> String {
        try XCTUnwrap(decoded.rawData.flatMap { String(data: $0, encoding: .utf8) })
    }

    private func assertShows(_ reason: String, _ decoded: MEDecodedMessage?, line: UInt = #line) throws {
        let decoded = try XCTUnwrap(decoded, line: line)
        XCTAssertEqual(try status(decoded), .decryptionFailed(reason: reason), line: line)
        XCTAssertEqual(decoded.securityInformation.encryptionError?.localizedDescription, reason, line: line)
        let shown = try text(decoded)
        XCTAssertTrue(shown.hasPrefix("Subject: Hi\n"), shown, line: line)
        XCTAssertTrue(shown.contains(reason), shown, line: line)
        XCTAssertFalse(shown.contains("PGP MESSAGE"), shown, line: line)
    }

    /// Whatever the signature says, which covers only the ciphertext.
    func testFailedDecryptionShowsTheReasonAndIsTriedAgain() throws {
        for signature in [SecurityStatus.signed(signers: []), .signatureInvalid(reason: "Bad."),
                          .signatureUnchecked(reason: "Broken.")] {
            let fake = FakeHelper(error: Self.cancelled)
            fake.signature = signature
            let handler = MessageSecurityHandler(helper: fake.helper)
            try assertShows("The prompt was cancelled.", handler.decodedMessage(forMessageData: Self.encryptedInside))

            fake.error = nil
            fake.signature = .signed(signers: [])
            for _ in 1...2 {
                let again = try XCTUnwrap(handler.decodedMessage(forMessageData: Self.encryptedInside))
                XCTAssertEqual(try status(again), .encrypted(signers: []))
                XCTAssertTrue(try text(again).contains("Hello"))
            }
            XCTAssertEqual(fake.decrypts, 2, "tried again after the failure, then cached")
        }
    }

    func testSlowDecryptionSaysThatGnuPGHasNotFinished() throws {
        let fake = FakeHelper()
        let (gate, open) = AsyncStream<Void>.makeStream()
        fake.gate = gate
        let handler = MessageSecurityHandler(helper: fake.helper, decodeTimeout: 0.5)
        try assertShows(IncomingMessage.decryptionPendingReason,
                        handler.decodedMessage(forMessageData: Self.encryptedInside))

        open.finish()
        // A second look may still time out on a busy machine before the first decode ends.
        let decrypted = XCTNSPredicateExpectation(predicate: NSPredicate { _, _ in
            handler.decodedMessage(forMessageData: Self.encryptedInside)?.securityInformation.encryptionError == nil
        }, object: nil)
        wait(for: [decrypted], timeout: 10)
        let again = try XCTUnwrap(handler.decodedMessage(forMessageData: Self.encryptedInside))
        XCTAssertTrue(try text(again).contains("Hello"))
        XCTAssertEqual(fake.decrypts, 1, "the running decode is joined, with no second prompt")
    }

    /// Also when its text is an encrypted block, which is not opened there.
    func testSignedMailWithoutAnEncryptedPartIsShownAndCachedAsBefore() throws {
        let block = "-----BEGIN PGP MESSAGE-----\n\nhQEMA1234\n-----END PGP MESSAGE-----"
        for body in ["Hello", block] {
            let fake = FakeHelper(error: Self.cancelled)
            fake.gate = AsyncStream { _ in }
            let handler = MessageSecurityHandler(helper: fake.helper)
            for _ in 1...2 {
                let decoded = try XCTUnwrap(handler.decodedMessage(
                    forMessageData: Self.signed("Content-Type: text/plain\n\n\(body)")))
                XCTAssertEqual(try status(decoded), .signed(signers: []))
                XCTAssertNil(decoded.securityInformation.encryptionError)
                XCTAssertTrue(try text(decoded).contains(body))
            }
            XCTAssertEqual(fake.decrypts, 0)
            XCTAssertEqual(fake.verifies, 1, "cached")
        }
    }

    /// Mail shows signed mail as it is while its check still runs.
    func testSlowCheckOfSignedMailIsLeftToMail() {
        let (gate, open) = AsyncStream<Void>.makeStream()
        let handler = MessageSecurityHandler(helper: .init(verify: { _, _ in
            for await _ in gate {}
            return .signed(signers: [])
        }), decodeTimeout: 0.2)
        XCTAssertNil(handler.decodedMessage(forMessageData: Self.signed("Content-Type: text/plain\n\nHello")))
        open.finish()
    }
}

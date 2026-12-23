// UncheckedSignatureTests.swift
// MailGPGExtensionTests

import MailKit
import XCTest

/// Signed mail while GnuPG or the helper fails: the signature was never
/// checked, so it is not invalid, and the next look checks it again (MGP-127).
final class UncheckedSignatureTests: XCTestCase {

    /// Stands in for the helper; gpg fails until `error` is nil.
    private final class FakeHelper: @unchecked Sendable {
        var error: NSError?
        var plaintext = Data()

        init(error: NSError?) { self.error = error }

        var helper: MessageSecurityHandler.Helper {
            MessageSecurityHandler.Helper(
                decrypt: { _ in (self.plaintext, .encrypted(signers: [])) },
                verify: { _, _ in
                    if let error = self.error { throw error }
                    return .signed(signers: [])
                })
        }
    }

    private static let signed = Data("""
        Subject: Hi
        Content-Type: multipart/signed; boundary="b"; protocol="application/pgp-signature"

        --b
        Content-Type: text/plain

        Hello
        --b
        Content-Type: application/pgp-signature

        -----BEGIN PGP SIGNATURE-----

        iQEz
        -----END PGP SIGNATURE-----
        --b--

        """.utf8)

    private static let encrypted = Data(
        "Subject: Hi\n\n-----BEGIN PGP MESSAGE-----\n\nhQEMA1234\n-----END PGP MESSAGE-----\n".utf8)

    private func status(_ decoded: MEDecodedMessage) throws -> SecurityStatus {
        try JSONDecoder().decode(SecurityStatus.self, from: try XCTUnwrap(decoded.context))
    }

    func testFailuresAreNotAnInvalidSignature() throws {
        let interrupted = NSError(domain: NSCocoaErrorDomain, code: NSXPCConnectionInterrupted)
        for (error, reason) in [(GPGXPCError.make(.gpgFailed, message: "Broken."), "Broken."),
                                (GPGXPCError.make(.gpgNotFound, message: "Missing."), "Missing."),
                                (interrupted, GPGXPCError.hostAppNotRunningMessage)] {
            let fake = FakeHelper(error: error)
            let handler = MessageSecurityHandler(helper: fake.helper)
            let decoded = try XCTUnwrap(handler.decodedMessage(forMessageData: Self.signed))
            XCTAssertEqual(try status(decoded), .signatureUnchecked(reason: reason))
            XCTAssertEqual(decoded.securityInformation.signingError?.localizedDescription, reason)
            XCTAssertTrue(decoded.securityInformation.signers.isEmpty)
            XCTAssertEqual(decoded.rawData, Self.signed)

            fake.error = nil
            let again = try XCTUnwrap(handler.decodedMessage(forMessageData: Self.signed))
            XCTAssertEqual(try status(again), .signed(signers: []), "checked again, not cached")
        }
    }

    func testSignedInsideEncryptedStillShowsTheText() throws {
        let fake = FakeHelper(error: GPGXPCError.make(.gpgFailed, message: "Broken."))
        fake.plaintext = Self.signed
        let handler = MessageSecurityHandler(helper: fake.helper)
        let decoded = try XCTUnwrap(handler.decodedMessage(forMessageData: Self.encrypted))
        XCTAssertEqual(try status(decoded), .signatureUnchecked(reason: "Broken."))
        XCTAssertTrue(decoded.securityInformation.isEncrypted)
        let shown = try XCTUnwrap(decoded.rawData.flatMap { String(data: $0, encoding: .utf8) })
        XCTAssertTrue(shown.contains("Hello"), shown)

        fake.error = nil
        let again = try XCTUnwrap(handler.decodedMessage(forMessageData: Self.encrypted))
        XCTAssertEqual(try status(again), .encrypted(signers: []))
    }

    /// A signature gpg can't check: the mail keeps its lock and text, and
    /// another try gives the same, so the result is cached (MGP-135).
    func testUnsupportedSignatureInsideEncryptionKeepsTheLock() throws {
        nonisolated(unsafe) var decrypts = 0
        let unsupported = SecurityStatus.signatureUnsupported(reason: "MD5.", encrypted: true)
        let handler = MessageSecurityHandler(helper: .init(decrypt: { _ in
            decrypts += 1
            return (Data("Subject: Hi\n\nHello\n".utf8), unsupported)
        }))
        for _ in 1...2 {
            let decoded = try XCTUnwrap(handler.decodedMessage(forMessageData: Self.encrypted))
            XCTAssertEqual(try status(decoded), unsupported)
            XCTAssertTrue(decoded.securityInformation.isEncrypted)
            XCTAssertTrue(decoded.securityInformation.signers.isEmpty)
            XCTAssertEqual(decoded.securityInformation.signingError?.localizedDescription, "MD5.")
            XCTAssertEqual(decoded.rawData, Data("Subject: Hi\n\nHello\n".utf8))
        }
        XCTAssertEqual(decrypts, 1)
    }

    /// Encrypted mail keeps its mark when its embedded signature fails; signed
    /// mail that never was encrypted gets none (MGP-142).
    func testSignatureFailureKeepsTheEncryptionMark() throws {
        for (failure, isEncrypted) in [
            (SecurityStatus.signatureInvalid(reason: "Bad.", encrypted: true), true),
            (.keyNotFound(keyID: "AAAA", encrypted: true), true),
            (.signatureInvalid(reason: "Bad."), false),
            (.keyNotFound(keyID: "AAAA"), false)
        ] {
            let handler = MessageSecurityHandler(helper: .init(
                decrypt: { _ in (Data("Subject: Hi\n\nHello\n".utf8), failure) }))
            let decoded = try XCTUnwrap(handler.decodedMessage(forMessageData: Self.encrypted))
            XCTAssertEqual(try status(decoded), failure)
            XCTAssertEqual(decoded.securityInformation.isEncrypted, isEncrypted, "\(failure)")
            XCTAssertTrue(decoded.securityInformation.signers.isEmpty)
        }
    }

    /// Mail can hang on a signature part in a message marked encrypted
    /// (`IncomingMessage.displayedMessage`), so it goes here too.
    func testFailedSignatureAroundASignedEntityShowsNoSignaturePart() throws {
        for failure in [
            SecurityStatus.signatureInvalid(reason: "Bad.", encrypted: true),
            .signatureUnsupported(reason: "MD5.", encrypted: true),
            .keyNotFound(keyID: "AAAA", encrypted: true)
        ] {
            let handler = MessageSecurityHandler(helper: .init(
                decrypt: { _ in (Self.signed, failure) }, verify: { _, _ in .signed(signers: []) }))
            let decoded = try XCTUnwrap(handler.decodedMessage(forMessageData: Self.encrypted))
            XCTAssertEqual(try status(decoded), failure)
            XCTAssertTrue(decoded.securityInformation.isEncrypted, "\(failure)")
            let shown = try XCTUnwrap(decoded.rawData.flatMap { String(data: $0, encoding: .utf8) })
            XCTAssertTrue(shown.contains("Hello"), shown)
            XCTAssertFalse(shown.contains("application/pgp-signature"), shown)
        }
    }

    /// A result that says something about the signature is still kept.
    func testInvalidSignatureIsCached() throws {
        nonisolated(unsafe) var checks = 0
        let handler = MessageSecurityHandler(helper: .init(verify: { _, _ in
            checks += 1
            return .signatureInvalid(reason: "Bad.")
        }))
        for _ in 1...2 {
            let decoded = try XCTUnwrap(handler.decodedMessage(forMessageData: Self.signed))
            XCTAssertEqual(try status(decoded), .signatureInvalid(reason: "Bad."))
        }
        XCTAssertEqual(checks, 1)
    }
}

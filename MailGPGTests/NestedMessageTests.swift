// NestedMessageTests.swift
// MailGPGTests – signed, signed inside encrypted and encrypted inside signed,
// through real GPG, the way the extension's decode takes them apart.

import XCTest
@testable import MailGPG

final class NestedMessageTests: XCTestCase {

    var homedir: TempGPGHomedir!
    var svc: GPGServiceImpl!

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

    private func decrypt(_ data: Data) throws -> (plaintext: Data, status: SecurityStatus) {
        var result: (Data?, Data?, Error?)
        let sem = DispatchSemaphore(value: 0)
        svc.decrypt(data: data) { result = ($0, $1, $2); sem.signal() }
        sem.wait()
        XCTAssertNil(result.2, "Decrypt error: \(String(describing: result.2))")
        let status = try xpcDecode(SecurityStatus.self, from: try XCTUnwrap(result.1))
        return (try XCTUnwrap(result.0), status)
    }

    private func verify(_ signed: Data, _ signature: Data) throws -> SecurityStatus {
        var result: (Data?, Error?)
        let sem = DispatchSemaphore(value: 0)
        svc.verify(data: signed, signature: signature) { result = ($0, $1); sem.signal() }
        sem.wait()
        XCTAssertNil(result.1, "Verify error: \(String(describing: result.1))")
        return try xpcDecode(SecurityStatus.self, from: try XCTUnwrap(result.0))
    }

    private func gpgOutput(_ args: [String], input: Data) throws -> Data {
        let (out, err, code) = try homedir.run(args + ["--batch", "--yes", "--trust-model", "always"], input: input)
        XCTAssertEqual(code, 0, "gpg \(args) failed: \(err)")
        return out
    }

    /// A signed entity as mutt and KMail write it, stored with LF headers, with
    /// CRLF content in the signed body: its headers end at its first blank line,
    /// not the first CRLF one inside the body.
    private func signedEntity(transferEncoding: String? = nil,
                              encode: (Data) -> String = { String(bytes: $0, encoding: .utf8) ?? "" }) throws -> String {
        let part = "Content-Type: text/plain; charset=us-ascii\nContent-Disposition: inline\n\n"
            + "Hello from mutt\r\n\r\n> quoted with CRLF\r\n"
        // RFC 3156 §5: the signature is over the CRLF canonical form.
        let canonical = part.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\n", with: "\r\n")
        let signature = try gpgOutput(["--detach-sign", "--armor", "--local-user", homedir.fingerprint],
                                      input: Data(canonical.utf8))
        return "Content-Type: multipart/signed; micalg=pgp-sha256;\n"
            + "\tprotocol=\"application/pgp-signature\"; boundary=\"mutt1\"\n"
            + "Content-Disposition: inline\n\n"
            + "--mutt1\n\(part)\n--mutt1\n"
            + "Content-Type: application/pgp-signature; name=\"signature.asc\"\n"
            + (transferEncoding.map { "Content-Transfer-Encoding: \($0)\n" } ?? "") + "\n"
            + encode(signature) + "\n--mutt1--\n"
    }

    private func encryptedMessage(_ entity: String) throws -> Data {
        let ciphertext = try gpgOutput(["--encrypt", "--armor", "--recipient", homedir.fingerprint],
                                       input: Data(entity.utf8))
        return Data(("From: \(homedir.email)\nTo: \(homedir.email)\nSubject: mutt\nMIME-Version: 1.0\n"
            + "Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"enc1\"\n\n"
            + "--enc1\nContent-Type: application/pgp-encrypted\n\nVersion: 1\n\n"
            + "--enc1\nContent-Type: application/octet-stream\n\n"
            + (try XCTUnwrap(String(data: ciphertext, encoding: .utf8))) + "\n--enc1--\n").utf8)
    }

    /// The status the reader sees for a message with a signed entity inside.
    private func assertInnerSignatureVerifies(_ message: Data, _ note: String = "") throws {
        let (plaintext, decryptStatus) = try decrypt(message)
        guard case .encrypted(let embedded) = decryptStatus else {
            return XCTFail("Expected .encrypted, got \(decryptStatus) \(note)")
        }
        XCTAssertTrue(embedded.isEmpty, "The signature is not one gpg --decrypt sees")

        let (signed, detached) = try XCTUnwrap(RawMessage.signedParts(of: plaintext),
                                               "The decrypted message must still be multipart/signed")
        let status = SecurityStatus.nested(decryption: decryptStatus, signature: try verify(signed, detached))
        guard case .encrypted(let signers) = status else {
            return XCTFail("Expected .encrypted with the inner signer, got \(status) \(note)")
        }
        XCTAssertEqual(signers.map(\.email), [homedir.email], note)
    }

    // MARK: - Encoded signature part

    /// The signature part as mail programs and scripts encode it (MGP-166).
    private static let signatureEncodings: [(name: String, encode: @Sendable (Data) -> String)] = [
        ("base64", { $0.base64EncodedString(options: [.lineLength76Characters, .endLineWithLineFeed]) }),
        ("Quoted-Printable", {
            (String(bytes: $0, encoding: .utf8) ?? "").replacingOccurrences(of: "=", with: "=3D")
        })
    ]

    func testEncodedSignaturePart_verifies() throws {
        for (name, encode) in Self.signatureEncodings {
            let entity = try signedEntity(transferEncoding: name, encode: encode)
            let (signed, detached) = try XCTUnwrap(RawMessage.signedParts(of: Data(entity.utf8)), name)
            guard case .signed(let signers) = try verify(signed, detached) else {
                XCTFail("Expected .signed for \(name)"); continue
            }
            XCTAssertEqual(signers.map(\.email), [homedir.email], name)
        }
    }

    func testEncodedSignaturePart_insideEncryption_verifies() throws {
        for (name, encode) in Self.signatureEncodings {
            let entity = try signedEntity(transferEncoding: name, encode: encode)
            try assertInnerSignatureVerifies(try encryptedMessage(entity), name)
        }
    }

    func testEncodedSignaturePart_changedTextIsInvalid() throws {
        for (name, encode) in Self.signatureEncodings {
            let entity = try signedEntity(transferEncoding: name, encode: encode)
                .replacingOccurrences(of: "Hello from mutt", with: "Hello from Mutt")
            let (signed, detached) = try XCTUnwrap(RawMessage.signedParts(of: Data(entity.utf8)), name)
            let status = try verify(signed, detached)
            guard case .signatureInvalid(let reason, _) = status else {
                XCTFail("Expected .signatureInvalid for \(name), got \(status)"); continue
            }
            XCTAssertTrue(reason.hasPrefix("Bad signature"), "\(name): \(reason)")
        }
    }

    /// Damaged base64, base64 of nothing, and base64 of something else.
    func testEncodedSignaturePart_undecodableIsInvalidNotUnsigned() throws {
        for body in ["LS0tL", "!!!!", "====", "SGVsbG8="] {
            let entity = try signedEntity(transferEncoding: "base64") { _ in body }
            let (signed, detached) = try XCTUnwrap(RawMessage.signedParts(of: Data(entity.utf8)), body)
            let status = try verify(signed, detached)
            guard case .signatureInvalid = status else {
                XCTFail("Expected .signatureInvalid for \(body), got \(status)"); continue
            }
        }
    }

    // MARK: - Signed inside encrypted

    /// mutt and KMail sign first, then encrypt the multipart/signed entity.
    func testMuttStyleSignedThenEncrypted_verifiesTheInnerSignature() throws {
        try assertInnerSignatureVerifies(try encryptedMessage(try signedEntity()))
    }

    // MARK: - Encrypted inside signed

    func testEncryptedThenSigned_decryptsTheSignedEntity() throws {
        var encrypted: Data?
        let encSem = DispatchSemaphore(value: 0)
        svc.encrypt(data: GPGCryptoTests.testMessage, recipientFingerprints: [homedir.fingerprint],
                    hiddenRecipientFingerprints: []) { data, _ in encrypted = data; encSem.signal() }
        encSem.wait()
        var signedMessage: Data?
        let signSem = DispatchSemaphore(value: 0)
        svc.sign(data: try XCTUnwrap(encrypted), signerKeyID: homedir.fingerprint) { data, _ in
            signedMessage = data; signSem.signal()
        }
        signSem.wait()
        let message = try XCTUnwrap(signedMessage)

        let (signed, detached) = try XCTUnwrap(RawMessage.signedParts(of: message))
        let signature = try verify(signed, detached)
        XCTAssertTrue(RawMessage.isMIMEEncrypted(signed), "The signed entity is the ciphertext")

        let (plaintext, decryptStatus) = try decrypt(RawMessage.replacingBody(of: message, with: signed))
        XCTAssertTrue(try XCTUnwrap(String(data: plaintext, encoding: .utf8)).contains("Hello, MailGPG!"))
        XCTAssertEqual(RawMessage.headerValues("from", in: plaintext), [homedir.email],
                       "The envelope survives into the decrypted message")
        let status = SecurityStatus.nested(decryption: decryptStatus, signature: signature)
        guard case .encrypted(let signers) = status else {
            return XCTFail("Expected .encrypted with the outer signer, got \(status)")
        }
        XCTAssertEqual(signers.map(\.email), [homedir.email])
    }

    // MARK: - Combining the layers

    private static let alice = Signer(email: "alice@example.com",
                                      fingerprint: String(repeating: "A", count: 40), trustLevel: .full)
    private static let bob = Signer(email: "bob@example.com",
                                    fingerprint: String(repeating: "B", count: 40), trustLevel: .full)

    func testNested_aFailingLayerIsTheStatus() {
        let invalid = SecurityStatus.signatureInvalid(reason: "bad")
        XCTAssertEqual(SecurityStatus.nested(decryption: .encrypted(signers: [Self.alice]), signature: invalid),
                       invalid)
        XCTAssertEqual(SecurityStatus.nested(decryption: invalid, signature: .signed(signers: [Self.alice])),
                       invalid)
        let unchecked = SecurityStatus.signatureUnchecked(reason: "broken")
        XCTAssertEqual(SecurityStatus.nested(decryption: .encrypted(signers: [Self.alice]), signature: unchecked),
                       unchecked)
        XCTAssertEqual(SecurityStatus.nested(decryption: invalid, signature: unchecked), invalid)
        let unsupported = SecurityStatus.signatureUnsupported(reason: "MD5", encrypted: false)
        XCTAssertEqual(SecurityStatus.nested(decryption: .encrypted(signers: []), signature: unsupported),
                       unsupported)
        XCTAssertEqual(SecurityStatus.nested(decryption: invalid, signature: unsupported), invalid)
        XCTAssertEqual(SecurityStatus.nested(decryption: invalid, signature: .keyNotFound(keyID: "AAAA")), invalid)
    }

    func testNested_signersOfBothLayersCountOnce() {
        XCTAssertEqual(
            SecurityStatus.nested(decryption: .encrypted(signers: [Self.alice]),
                                  signature: .signed(signers: [Self.bob, Self.alice])),
            .encrypted(signers: [Self.alice, Self.bob]))
    }
}

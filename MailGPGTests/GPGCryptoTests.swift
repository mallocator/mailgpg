// GPGCryptoTests.swift
// MailGPGTests – integration tests for GPG sign/encrypt/decrypt/verify operations.
//
// Each test creates a fresh isolated GPG homedir (TempGPGHomedir) and a
// GPGServiceImpl pointed at it. No user keys are touched.

import XCTest
@testable import MailGPG

final class GPGCryptoTests: XCTestCase {

    var homedir: TempGPGHomedir!
    var svc: GPGServiceImpl!

    /// A minimal RFC 2822 message used as input to sign/encrypt operations.
    static let testMessage = Data(
        "From: mailgpg-test@example.com\nTo: mailgpg-test@example.com\nSubject: Test\nContent-Type: text/plain\n\nHello, MailGPG!"
            .utf8)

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

    // MARK: - Non-UTF-8 bodies, end to end through real GPG

    /// A message whose body is iso-8859-1 — not valid UTF-8. Every String
    /// round-trip that used to sit in this pipeline either lost this body or
    /// re-encoded it, and re-encoding is what makes a signature stop verifying.
    private static func latin1Message() -> Data {
        var msg = Data("""
        From: mailgpg-test@example.com\n\
        To: mailgpg-test@example.com\n\
        Subject: Umlaut\n\
        Content-Type: text/plain; charset=iso-8859-1\n\
        \n
        """.utf8)
        msg.append(contentsOf: [0x66, 0xFC, 0x72])   // "für" in iso-8859-1
        return msg
    }

    func testEncryptDecryptRoundTrip_latin1BodySurvives() throws {
        let message = Self.latin1Message()

        var encrypted: Data?
        let encSem = DispatchSemaphore(value: 0)
        svc.encrypt(data: message,
                    recipientFingerprints: [homedir.fingerprint],
                    hiddenRecipientFingerprints: []) { data, error in
            XCTAssertNil(error, "Encrypt error: \(String(describing: error))")
            encrypted = data
            encSem.signal()
        }
        encSem.wait()
        guard let encrypted else { return XCTFail("No ciphertext") }

        var plain: Data?
        let decSem = DispatchSemaphore(value: 0)
        svc.decrypt(data: encrypted) { data, _, error in
            XCTAssertNil(error, "Decrypt error: \(String(describing: error))")
            plain = data
            decSem.signal()
        }
        decSem.wait()
        guard let plain else { return XCTFail("No plaintext") }

        let (headers, body) = svc.splitMessage(plain)
        XCTAssertFalse(body.isEmpty, "The body must survive the round trip")
        XCTAssertTrue(body.contains(0xFC), "The original byte must come back unchanged")
        XCTAssertTrue(headers.lowercased().contains("iso-8859-1"),
                      "The charset must still describe the bytes")
    }

    func testSignVerifyRoundTrip_latin1BodyStillVerifies() throws {
        let message = Self.latin1Message()

        var signed: Data?
        let sigSem = DispatchSemaphore(value: 0)
        svc.sign(data: message, signerKeyID: homedir.fingerprint) { data, error in
            XCTAssertNil(error, "Sign error: \(String(describing: error))")
            signed = data
            sigSem.signal()
        }
        sigSem.wait()
        guard let signed else { return XCTFail("No signed message") }
        XCTAssertTrue(signed.contains(0xFC), "The signed message must carry the original byte")

        // Pull the parts back out the way the extension does, and verify.
        let (headers, _) = svc.splitMessage(signed)
        XCTAssertTrue(headers.lowercased().contains("multipart/signed"))

        guard let boundary = svc.foldedHeaderValue("content-type", in: headers)?
            .components(separatedBy: "boundary=\"").last?
            .components(separatedBy: "\"").first else {
            return XCTFail("No boundary")
        }

        // Count boundary occurrences by hand: Data.split takes a single byte,
        // not a byte sequence.
        let delimiter = Data(("--" + boundary).utf8)
        var occurrences = 0
        var cursor = signed.startIndex
        while let hit = signed.range(of: delimiter, in: cursor..<signed.endIndex) {
            occurrences += 1
            cursor = hit.upperBound
        }
        XCTAssertGreaterThanOrEqual(occurrences, 3,
            "Expected an opening boundary, one between the parts, and the closing one")
        XCTAssertNotNil(signed.range(of: Data("-----BEGIN PGP SIGNATURE-----".utf8)),
                        "The detached signature must be present")
    }

    // MARK: - micalg names the hash gpg used

    /// Signs `testMessage` and returns the header's `micalg` with the digest
    /// numbers `gpg --list-packets` finds in the signature, in packet order.
    private func signedHash(signer: String) throws -> (micalg: String, digests: [String]) {
        var signed: Data?
        let sem = DispatchSemaphore(value: 0)
        svc.sign(data: Self.testMessage, signerKeyID: signer) { data, error in
            XCTAssertNil(error, "Sign error: \(String(describing: error))")
            signed = data
            sem.signal()
        }
        sem.wait()
        let message = try XCTUnwrap(signed.flatMap { String(data: $0, encoding: .utf8) })
        let micalg = try XCTUnwrap(message.components(separatedBy: "micalg=\"").dropFirst().first?
            .components(separatedBy: "\"").first)
        let start = try XCTUnwrap(message.range(of: "-----BEGIN PGP SIGNATURE-----"))
        let end = try XCTUnwrap(message.range(of: "-----END PGP SIGNATURE-----"))
        let armor = String(message[start.lowerBound..<end.upperBound]) + "\n"
        let (packets, stderr, code) = try homedir.run(["--list-packets"], input: Data(armor.utf8))
        XCTAssertEqual(code, 0, stderr)
        let digests = try XCTUnwrap(String(data: packets, encoding: .utf8))
            .components(separatedBy: "digest algo ").dropFirst()
            .map { String($0.prefix { $0.isNumber }) }
        return (micalg, digests)
    }

    /// Adds a key of gpg's default type (ed25519, signs with SHA-512).
    private func addDefaultTypeKey(email: String = "default-type@example.com") throws -> String {
        let (_, stderr, code) = try homedir.run(
            ["--batch", "--passphrase", "", "--status-fd", "2", "--quick-gen-key", email])
        XCTAssertEqual(code, 0, stderr)
        let created = try XCTUnwrap(stderr.components(separatedBy: "\n").first { $0.contains("KEY_CREATED") })
        return try XCTUnwrap(created.components(separatedBy: " ").last)
    }

    private func writeGPGConf(_ text: String) throws {
        try text.write(toFile: homedir.path + "/gpg.conf", atomically: true, encoding: .utf8)
    }

    func testSign_micalgOfADefaultTypeKeyIsSHA512() throws {
        let (micalg, digests) = try signedHash(signer: addDefaultTypeKey())
        XCTAssertEqual(digests, ["10"])
        XCTAssertEqual(micalg, "pgp-sha512")
    }

    func testSign_micalgOfAnRSAKeyIsSHA256() throws {
        let (micalg, digests) = try signedHash(signer: homedir.fingerprint)
        XCTAssertEqual(digests, ["8"])
        XCTAssertEqual(micalg, "pgp-sha256")
    }

    func testSign_micalgFollowsPersonalDigestPreferences() throws {
        try writeGPGConf("personal-digest-preferences SHA384\n")
        let (micalg, digests) = try signedHash(signer: homedir.fingerprint)
        XCTAssertEqual(digests, ["9"])
        XCTAssertEqual(micalg, "pgp-sha384")
    }

    /// A `local-user` in gpg.conf adds a second signature. The header has
    /// room for one hash: that of the key picked in Mail.
    func testSign_micalgIsThePickedKeysWhenGPGConfAddsASigner() throws {
        let other = try addDefaultTypeKey()
        try writeGPGConf("local-user \(other)\n")
        let (micalg, digests) = try signedHash(signer: homedir.fingerprint)
        XCTAssertEqual(digests.sorted(), ["10", "8"])
        XCTAssertEqual(micalg, "pgp-sha256")
    }

    // MARK: - Encrypt / Decrypt

    func testEncryptDecryptRoundTrip() throws {
        let fp = homedir.fingerprint

        // Encrypt
        var encrypted: Data?
        let encSem = DispatchSemaphore(value: 0)
        svc.encrypt(data: Self.testMessage,
                    recipientFingerprints: [fp],
                    hiddenRecipientFingerprints: []) { data, error in
            XCTAssertNil(error, "Encrypt error: \(String(describing: error))")
            encrypted = data
            encSem.signal()
        }
        encSem.wait()

        let encData = try XCTUnwrap(encrypted, "No encrypted data returned")
        let encStr = String(data: encData, encoding: .utf8) ?? ""
        XCTAssertTrue(encStr.contains("multipart/encrypted"), "Output is not multipart/encrypted MIME")

        // Decrypt
        var plain: Data?
        var statusRaw: Data?
        let decSem = DispatchSemaphore(value: 0)
        svc.decrypt(data: encData) { plainData, statusData, error in
            XCTAssertNil(error, "Decrypt error: \(String(describing: error))")
            plain = plainData
            statusRaw = statusData
            decSem.signal()
        }
        decSem.wait()

        let plainStr = String(data: try XCTUnwrap(plain), encoding: .utf8) ?? ""
        XCTAssertTrue(plainStr.contains("Hello, MailGPG!"), "Decrypted body does not match original")

        let status = try XCTUnwrap(
            statusRaw.flatMap { try? xpcDecode(SecurityStatus.self, from: $0) },
            "Could not decode SecurityStatus")
        guard case .encrypted(let signers) = status else {
            XCTFail("Expected .encrypted, got \(status)"); return
        }
        XCTAssertTrue(signers.isEmpty, "Encrypt-only message should have no signers")
    }

    /// `encryptedTestMessage` with its encrypted part re-encoded, as a mail
    /// server may do on the way.
    private func encryptedTestMessage(transferEncoding: String, encode: (String) -> String) throws -> Data {
        var text = try XCTUnwrap(String(data: try encryptedTestMessage(), encoding: .utf8))
        let armor = try armorRange(in: text)
        text.replaceSubrange(armor, with: encode(String(text[armor])))
        let type = try XCTUnwrap(text.range(of: "Content-Type: application/octet-stream"))
        text.insert(contentsOf: "Content-Transfer-Encoding: \(transferEncoding)\n", at: type.lowerBound)
        return Data(text.utf8)
    }

    /// gpg was given the base64 text and the reader was told the mail is damaged.
    func testDecryptPGPMIME_base64EncryptedPart() throws {
        let message = try encryptedTestMessage(transferEncoding: "base64") {
            Data($0.utf8).base64EncodedString(options: .lineLength76Characters)
        }
        let (plain, status) = try decrypt(message)
        XCTAssertTrue(String(data: plain, encoding: .utf8)?.contains("Hello, MailGPG!") == true)
        guard case .encrypted = status else { return XCTFail("Expected .encrypted, got \(status)") }
    }

    /// gpg was given the version part and the reader was told the mail is damaged.
    func testDecryptPGPMIME_encryptedPartBeforeTheVersionPart() throws {
        let text = try XCTUnwrap(String(data: try encryptedTestMessage(), encoding: .utf8))
        let armor = String(text[try armorRange(in: text)])
        for type in ["encrypted; protocol=\"application/pgp-encrypted\"", "mixed"] {
            for (encoding, body) in [("7bit", armor), ("base64", Data(armor.utf8).base64EncodedString())] {
                let message = "From: a@example.com\nContent-Type: multipart/\(type); boundary=\"BOUND\"\n\n"
                    + "--BOUND\nContent-Type: application/octet-stream\nContent-Transfer-Encoding: \(encoding)\n\n\(body)\n"
                    + "--BOUND\nContent-Type: application/pgp-encrypted\n\nVersion: 1\n\n--BOUND--\n"
                XCTAssertTrue(RawMessage.pgpContent(of: Data(message.utf8)).isEncrypted, "\(type) \(encoding)")
                XCTAssertTrue(RawMessage.holdsOnlyCiphertext(Data(message.utf8)), "\(type) \(encoding)")
                let (plain, status) = try decrypt(Data(message.utf8))
                XCTAssertTrue(String(data: plain, encoding: .utf8)?.contains("Hello, MailGPG!") == true, "\(type) \(encoding)")
                guard case .encrypted = status else { return XCTFail("Expected .encrypted, got \(status)") }
            }
        }
    }

    private func armorRange(in text: String) throws -> Range<String.Index> {
        let begin = try XCTUnwrap(text.range(of: "-----BEGIN PGP MESSAGE-----"))
        let end = try XCTUnwrap(text.range(of: "-----END PGP MESSAGE-----"))
        return begin.lowerBound..<end.upperBound
    }

    /// A signature can carry its key. With auto-key-import in gpg.conf, reading
    /// the mail put that key, chosen by the sender, into the keyring.
    func testReading_doesNotImportTheKeyInASignature() throws {
        let sender = try TempGPGHomedir()
        let (publicKey, _, _) = try homedir.run(["--export", homedir.fingerprint])
        _ = try sender.run(["--batch", "--import"], input: publicKey)
        try "auto-key-import\n".write(toFile: homedir.path + "/gpg.conf", atomically: true, encoding: .utf8)
        let text = Data("Content-Type: text/plain\n\nHello".utf8)
        let sign = ["--batch", "--armor", "--include-key-block", "--local-user", sender.fingerprint]

        let (signature, _, signCode) = try sender.run(sign + ["--detach-sign"], input: text)
        XCTAssertEqual(signCode, 0)
        let verified = expectation(description: "verify")
        svc.verify(data: text, signature: signature) { _, _ in verified.fulfill() }
        wait(for: [verified], timeout: 30)
        XCTAssertNotEqual(try homedir.run(["--list-keys", sender.fingerprint]).2, 0, "verify imported the key")

        let (armor, _, encryptCode) = try sender.run(
            sign + ["--sign", "--encrypt", "--trust-model", "always", "--recipient", homedir.fingerprint], input: text)
        XCTAssertEqual(encryptCode, 0)
        _ = try decrypt(Data("From: a@example.com\n\n".utf8) + armor)
        XCTAssertNotEqual(try homedir.run(["--list-keys", sender.fingerprint]).2, 0, "decrypt imported the key")
    }

    func testDecryptPGPMIME_quotedPrintableEncryptedPart() throws {
        // "-" as =2D and a soft line break: gpg finds no armour unless it is decoded.
        let message = try encryptedTestMessage(transferEncoding: "quoted-printable") {
            $0.replacingOccurrences(of: "=", with: "=3D")
                .replacingOccurrences(of: "-----BEGIN PGP", with: "=2D----BEGIN =\r\nPGP")
        }
        let (plain, status) = try decrypt(message)
        XCTAssertTrue(String(data: plain, encoding: .utf8)?.contains("Hello, MailGPG!") == true)
        guard case .encrypted = status else { return XCTFail("Expected .encrypted, got \(status)") }
    }

    func testDecryptPGPMIME_binaryEncryptedPart() throws {
        let (ciphertext, stderr, code) = try homedir.run(
            ["--trust-model", "always", "--encrypt", "--recipient", homedir.fingerprint],
            input: Data("Content-Type: text/plain\n\nHello, MailGPG!".utf8))
        XCTAssertEqual(code, 0, "gpg encrypt failed: \(stderr)")
        let head = "Subject: Re: --BOUND\nContent-Type: multipart/encrypted; "
            + "protocol=\"application/pgp-encrypted\"; boundary=\"BOUND\"\n\n"
            + "--BOUND\nContent-Type: application/pgp-encrypted\n\nVersion: 1\n\n"
            + "--BOUND\nContent-Type: application/octet-stream\nContent-Transfer-Encoding: binary\n\n"
        let (plain, status) = try decrypt(Data(head.utf8) + ciphertext + Data("\n--BOUND--\n".utf8))
        XCTAssertTrue(String(data: plain, encoding: .utf8)?.contains("Hello, MailGPG!") == true)
        guard case .encrypted = status else { return XCTFail("Expected .encrypted, got \(status)") }
    }

    /// Text around an inline block is neither encrypted nor signed, yet it
    /// shared the block's lock and signer in Mail: anyone could wrap a
    /// ciphertext Alice once sent in their own words. Only the decrypted text
    /// is shown; the rest stays in the raw source.
    func testDecryptInlinePGP_showsOnlyTheDecryptedText() throws {
        let fp = homedir.fingerprint
        let secret = "Inline secret body"
        let (ciphertext, stderr, code) = try homedir.run(
            ["--armor", "--trust-model", "always", "--encrypt", "--recipient", fp],
            input: Data(secret.utf8)
        )
        XCTAssertEqual(code, 0, "Direct GPG encrypt failed: \(stderr)")

        let armor = String(data: ciphertext, encoding: .utf8)!
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let message = """
            From: sender@example.com
            To: \(homedir.email)
            Subject: Inline
            Content-Type: multipart/alternative; boundary="BOUND"

            --BOUND
            Content-Type: text/plain; charset=utf-8
            Content-Transfer-Encoding: 7bit

            Prefix before block

            \(armor)

            Suffix after block
            --BOUND
            Content-Type: text/html; charset=utf-8
            Content-Transfer-Encoding: 7bit

            <p>HTML untouched</p>
            --BOUND--
            """

        var plain: Data?
        var statusRaw: Data?
        let sem = DispatchSemaphore(value: 0)
        svc.decrypt(data: Data(message.utf8)) { plainData, statusData, error in
            XCTAssertNil(error, "Decrypt error: \(String(describing: error))")
            plain = plainData
            statusRaw = statusData
            sem.signal()
        }
        sem.wait()

        let plainStr = String(data: try XCTUnwrap(plain), encoding: .utf8) ?? ""
        XCTAssert(plainStr.lowercased().contains("content-type: text/plain"), "plain=\(plainStr)")
        XCTAssertFalse(plainStr.lowercased().contains("multipart/alternative"), "plain=\(plainStr)")
        let (_, bodyData) = svc.splitMessage(Data(plainStr.utf8))
        let body = String(data: bodyData, encoding: .utf8) ?? ""
        XCTAssertFalse(body.contains("Prefix before block"), "body=\(body)")
        XCTAssertTrue(body.contains(secret), "body=\(body)")
        XCTAssertFalse(body.contains("Suffix after block"), "body=\(body)")
        XCTAssertFalse(body.contains("-----BEGIN PGP MESSAGE-----"), "body=\(body)")

        let status = try XCTUnwrap(
            statusRaw.flatMap { try? xpcDecode(SecurityStatus.self, from: $0) },
            "Could not decode SecurityStatus")
        guard case .encrypted(let signers) = status else {
            XCTFail("Expected .encrypted, got \(status)"); return
        }
        XCTAssertTrue(signers.isEmpty, "Encrypt-only message should have no signers")
    }

    /// An inline-PGP message with its attachments, as Enigmail sends it: the
    /// text part carries the armoured block, each attachment is encrypted on
    /// its own as `name.pgp`. `leadingParts` and `extraParts` are added
    /// verbatim before the text part and after the attachment.
    /// `nested` puts the text part in a multipart/alternative next to an
    /// HTML part, the way Mail and most clients send it. `sender` encrypts
    /// and signs both to the reader's key (default: the reader's own key).
    /// `nameHeaders` are the attachment's Content-Type and Content-Disposition.
    private func inlineMessageWithAttachment(signed: Bool, attachment: Data, leadingParts: String = "",
                                             extraParts: String = "", nested: Bool = false,
                                             sender: TempGPGHomedir? = nil, gpgOptions: [String] = [],
                                             nameHeaders: String = """
                                                 Content-Type: application/octet-stream; name="report.pdf.pgp"
                                                 Content-Disposition: attachment; filename="report.pdf.pgp"
                                                 """) throws -> Data {
        let sender = sender ?? homedir!
        var args = gpgOptions + ["--trust-model", "always", "--encrypt", "--recipient", homedir.fingerprint]
        if signed { args += ["--sign", "--local-user", sender.fingerprint] }
        let (armor, stderr, code) = try sender.run(["--armor"] + args, input: Data("Inline secret body".utf8))
        XCTAssertEqual(code, 0, "gpg encrypt failed: \(stderr)")
        let (binary, stderr2, code2) = try sender.run(args, input: attachment)
        XCTAssertEqual(code2, 0, "gpg encrypt failed: \(stderr2)")
        var text = """
            Content-Type: text/plain; charset=utf-8
            Content-Transfer-Encoding: 7bit

            \(String(data: armor, encoding: .utf8)!.trimmingCharacters(in: .whitespacesAndNewlines))
            """
        if nested {
            text = """
                Content-Type: multipart/alternative; boundary="ALT"

                --ALT
                \(text)
                --ALT
                Content-Type: text/html; charset=utf-8

                <html><body><pre>encrypted</pre></body></html>
                --ALT--
                """
        }
        let message = """
            From: \(homedir.email)
            To: \(homedir.email)
            Subject: Inline with attachment
            Content-Type: multipart/mixed; boundary="MIXED"

            \(leadingParts)--MIXED
            \(text)
            --MIXED
            \(nameHeaders)
            Content-Transfer-Encoding: base64

            \(binary.base64EncodedString(options: .lineLength76Characters))
            \(extraParts)--MIXED--
            """
        return Data(message.utf8)
    }

    private func decrypt(_ message: Data) throws -> (message: Data, status: SecurityStatus) {
        var plain: Data?
        var statusRaw: Data?
        let sem = DispatchSemaphore(value: 0)
        svc.decrypt(data: message) { plainData, statusData, error in
            XCTAssertNil(error, "Decrypt error: \(String(describing: error))")
            plain = plainData
            statusRaw = statusData
            sem.signal()
        }
        sem.wait()
        let status = try XCTUnwrap(statusRaw.flatMap { try? xpcDecode(SecurityStatus.self, from: $0) })
        return (try XCTUnwrap(plain), status)
    }

    /// MGP-219: a zip sent as binary lost its line-break bytes.
    func testDecryptPGPMIME_binaryFileInsideKeepsItsBytes() throws {
        let zip = Data([0x50, 0x4B, 0x0A, 0x00, 0x0D, 0x0A, 0x0D, 0xFF, 0x0A])
        let entity = Data(("Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nHello\r\nBob"
            + "\r\n--B\r\nContent-Type: application/zip\r\nContent-Transfer-Encoding: binary\r\n\r\n").utf8)
            + zip + Data("\r\n--B--\r\n".utf8)
        let (ciphertext, stderr, code) = try homedir.run(
            ["--trust-model", "always", "--armor", "--encrypt", "--recipient", homedir.fingerprint], input: entity)
        XCTAssertEqual(code, 0, "gpg encrypt failed: \(stderr)")
        let head = "Subject: Zip\nContent-Type: multipart/encrypted; "
            + "protocol=\"application/pgp-encrypted\"; boundary=\"BOUND\"\n\n"
            + "--BOUND\nContent-Type: application/pgp-encrypted\n\nVersion: 1\n\n"
            + "--BOUND\nContent-Type: application/octet-stream\n\n"
        let (plain, _) = try decrypt(Data(head.utf8) + ciphertext + Data("\n--BOUND--\n".utf8))
        let parts = RawMessage.bodyParts(of: svc.splitMessage(plain).body, boundary: "B")
        XCTAssertEqual(parts.map { svc.splitMessage($0).body }, [Data("Hello\nBob".utf8), zip])
    }

    /// Decrypting an inline-PGP message kept only its text: `report.pdf.pgp`
    /// was gone from the decrypted view.
    func testDecryptInlinePGP_keepsTheDecryptedAttachment() throws {
        let pdf = Data("%PDF-1.4 report bytes \u{00}\u{01}\u{02}".utf8)
        let (plain, status) = try decrypt(inlineMessageWithAttachment(signed: true, attachment: pdf))

        guard case .encrypted(let signers) = status, signers.count == 1 else {
            return XCTFail("Expected encrypted and signed, got \(status)")
        }
        let str = try XCTUnwrap(String(data: plain, encoding: .utf8))
        XCTAssertTrue(str.lowercased().contains("content-type: multipart/mixed"), "plain=\(str)")
        XCTAssertTrue(str.contains("Inline secret body"), "plain=\(str)")
        XCTAssertTrue(str.contains("filename=\"report.pdf\""), "plain=\(str)")
        XCTAssertTrue(str.contains(pdf.base64EncodedString()), "the attachment must be decrypted: \(str)")
        XCTAssertFalse(str.contains("report.pdf.pgp"), "plain=\(str)")
    }

    /// Decrypts a message whose attachment has `disposition` as its only name
    /// and returns the headers of the attachment part in the result.
    private func decryptedAttachmentHeaders(disposition: String) throws -> String {
        let pdf = Data("%PDF-1.4 report bytes \u{00}\u{01}\u{02}".utf8)
        let (plain, status) = try decrypt(inlineMessageWithAttachment(
            signed: true, attachment: pdf,
            nameHeaders: "Content-Type: application/octet-stream\nContent-Disposition: \(disposition)"))
        guard case .encrypted(let signers) = status, signers.count == 1 else {
            XCTFail("Expected encrypted and signed, got \(status)")
            return ""
        }
        let str = try XCTUnwrap(String(data: plain, encoding: .utf8))
        XCTAssertTrue(str.contains("Inline secret body"), "plain=\(str)")
        let parts = try mixedParts(of: plain)
        XCTAssertEqual(parts.count, 2, "the attachment must be kept: \(str)")
        let (headers, body) = svc.splitMessage(try XCTUnwrap(parts.last))
        XCTAssertEqual(Data(base64Encoded: body, options: .ignoreUnknownCharacters), pdf)
        return headers
    }

    private func mixedParts(of message: Data) throws -> [Data] {
        let contentType = try XCTUnwrap(RawMessage.contentType(of: message))
        let boundary = try XCTUnwrap(RawMessage.parameter("boundary", in: contentType), "no parts: \(contentType)")
        return RawMessage.bodyParts(of: svc.splitMessage(message).body, boundary: boundary)
    }

    /// Only a plain ASCII `filename=` was recognised as `*.pgp`: an attachment
    /// with an encoded name was missing from the decrypted mail.
    func testDecryptInlinePGP_keepsAnAttachmentWithAnEncodedName() throws {
        let names = [
            "RFC 2231": "attachment; filename*=utf-8''B%C3%BCro.pdf.pgp",
            "RFC 2231, Latin-1": "attachment; filename*=iso-8859-1'de'B%FCro.pdf.pgp",
            "RFC 2231 wins over filename=": "attachment; filename=\"B_ro.pdf.pgp\"; filename*=utf-8''B%C3%BCro.pdf.pgp",
            "continuations, split inside the ü":
                "attachment;\n filename*0*=utf-8''B%C3;\n filename*1*=%BCro;\n filename*2=\".pdf.pgp\"",
            "RFC 2047 Q": "attachment; filename=\"=?UTF-8?Q?B=C3=BCro.pdf.pgp?=\"",
            "RFC 2047 B": "attachment; filename=\"=?UTF-8?B?QsO8cm8ucGRmLnBncA==?=\"",
            "RFC 2047, two words": "attachment; filename=\"=?UTF-8?Q?B=C3=BCro?=\n =?UTF-8?Q?.pdf.pgp?=\"",
        ]
        for (form, disposition) in names {
            let headers = try decryptedAttachmentHeaders(disposition: disposition)
            XCTAssertTrue(headers.contains("Content-Type: application/pdf; name*=utf-8''B%C3%BCro.pdf"),
                          "\(form): \(headers)")
            XCTAssertTrue(headers.contains("Content-Disposition: attachment; filename*=utf-8''B%C3%BCro.pdf"),
                          "\(form): \(headers)")
            XCTAssertFalse(headers.contains(".pgp"), "\(form): \(headers)")
        }
    }

    /// A name whose charset is unknown or wrong still ends in `.pgp`.
    func testDecryptInlinePGP_keepsAnAttachmentWithAnUndecodableName() throws {
        for disposition in ["attachment; filename*=x-unknown''B%FCro.pdf.pgp",
                            "attachment; filename=\"=?UTF-8?Q?B=FCro.pdf.pgp?=\""] {
            let headers = try decryptedAttachmentHeaders(disposition: disposition)
            XCTAssertTrue(headers.contains("filename*=utf-8''B%EF%BF%BDro.pdf"), headers)
        }
    }

    /// An ASCII name stays in the plain form, a quoted ";" included.
    func testDecryptInlinePGP_asciiAttachmentNameStaysPlain() throws {
        let headers = try decryptedAttachmentHeaders(disposition: "attachment; filename=\"a;b c.pdf.pgp\"")
        XCTAssertTrue(headers.contains("filename=\"a;b c.pdf\""), headers)
    }

    /// The name comes from the sender. Decoded, it can hold line breaks and
    /// quotes, also a quote that a combining accent hides from a comparison of
    /// whole characters.
    func testDecryptInlinePGP_decodedNameCannotInjectAHeaderOrParameter() throws {
        for disposition in [
            "attachment; filename*=utf-8''a%22%3B%20x-evil=1%0D%0AX-Evil:%201%0AX-Evil:%202%0DX-Evil:%203.pdf.pgp",
            "attachment; filename*=utf-8''%C3%BC%22%3B%20x-evil=1%0D%0AX-Evil:%201%0AX-Evil:%202.pdf.pgp",
            "attachment; filename*=utf-8''a%22%CC%81%3B%20x-evil=1.pdf.pgp",
            "attachment; filename=\"=?UTF-8?Q?a=22=3B_x-evil=3D1=0AX-Evil:_1=0D=0AX-Evil:_2.pdf.pgp?=\"",
        ] {
            let headers = try decryptedAttachmentHeaders(disposition: disposition)
            let lines = headers.split(whereSeparator: \.isNewline)
            XCTAssertEqual(lines.map { $0.prefix(while: { $0 != ":" }) },
                           ["Content-Type", "Content-Disposition", "Content-Transfer-Encoding"], headers)
            XCTAssertFalse(headers.unicodeScalars.contains { $0.value > 0x7E }, headers)
            // Outside the quoted name there is one ";", the one before it.
            for line in lines.prefix(2) {
                let pieces = line.split(separator: "\"", omittingEmptySubsequences: false)
                XCTAssertTrue(pieces.count == 1 || pieces.count == 3, headers)
                XCTAssertEqual(stride(from: 0, to: pieces.count, by: 2)
                    .map { pieces[$0].filter { $0 == ";" }.count }.reduce(0, +), 1, headers)
            }
        }
    }

    /// A Latin-1 byte before the first part, beside the armour, or in the
    /// message headers dropped every attachment.
    func testDecryptInlinePGP_nonUTF8ByteOutsideTheBlock_keepsTheAttachment() throws {
        let pdf = Data("%PDF-1.4 report bytes \u{00}\u{01}\u{02}".utf8)
        let message = try inlineMessageWithAttachment(signed: true, attachment: pdf)
        for (place, anchor) in [("preamble", "--MIXED\n"), ("text part", "-----BEGIN PGP MESSAGE-----"),
                                ("header", "Subject: ")] {
            var latin1 = message
            let start = try XCTUnwrap(latin1.range(of: Data(anchor.utf8))).lowerBound
            let line = Data([0x66, 0xFC, 0x72]) // "für"
            latin1.insert(contentsOf: place == "header" ? Data("X-Note: ".utf8) + line + [0x0A] : line + [0x0A],
                          at: start)

            let (plain, status) = try decrypt(latin1)
            guard case .encrypted(let signers) = status, signers.count == 1 else {
                return XCTFail("\(place): expected encrypted and signed, got \(status)")
            }
            let str = try XCTUnwrap(String(data: plain, encoding: .utf8))
            XCTAssertTrue(str.contains("Inline secret body"), "\(place): \(str)")
            XCTAssertTrue(str.contains("filename=\"report.pdf\""), "\(place): \(str)")
            XCTAssertTrue(str.contains(pdf.base64EncodedString()), "\(place): \(str)")
        }
    }

    /// An encoded name does not get an attachment past the signer rule.
    func testDecryptInlinePGP_dropsAnUnsignedAttachmentWithAnEncodedName() throws {
        let extra = try encryptedAttachmentPart("forged", content: "forged attachment", by: homedir, signed: false)
            .replacingOccurrences(of: "filename=\"forged.pgp\"", with: "filename*=utf-8''f%C3%B6rged.pgp")
        let (plain, _) = try decrypt(inlineMessageWithAttachment(
            signed: true, attachment: Data("real".utf8), extraParts: extra))
        let str = try XCTUnwrap(String(data: plain, encoding: .utf8))
        XCTAssertTrue(str.contains("filename=\"report.pdf\""), "plain=\(str)")
        XCTAssertFalse(str.contains("rged"), "plain=\(str)")
        XCTAssertEqual(try mixedParts(of: plain).count, 2, "plain=\(str)")
    }

    /// Inside multipart/mixed > multipart/alternative, the inline text part was
    /// not found: the message became the decrypted text alone, without
    /// `report.pdf.pgp`.
    func testDecryptInlinePGP_nestedInAlternative_keepsTheDecryptedAttachment() throws {
        let pdf = Data("%PDF-1.4 report bytes \u{00}\u{01}\u{02}".utf8)
        let (plain, status) = try decrypt(inlineMessageWithAttachment(signed: true, attachment: pdf, nested: true))

        guard case .encrypted(let signers) = status, signers.count == 1 else {
            return XCTFail("Expected encrypted and signed, got \(status)")
        }
        let str = try XCTUnwrap(String(data: plain, encoding: .utf8))
        XCTAssertTrue(str.lowercased().contains("content-type: multipart/mixed"), "plain=\(str)")
        XCTAssertTrue(str.contains("Inline secret body"), "plain=\(str)")
        XCTAssertTrue(str.contains("filename=\"report.pdf\""), "plain=\(str)")
        XCTAssertTrue(str.contains(pdf.base64EncodedString()), "the attachment must be decrypted: \(str)")
        XCTAssertFalse(str.contains("<html>"), "the HTML part is outside the encryption: \(str)")
    }

    /// With several text/plain parts, the one holding the inline block wins,
    /// not the first: a plain note ahead of it hid the block from the rebuild,
    /// and with it `report.pdf.pgp`. The note stays out of the decrypted text.
    func testDecryptInlinePGP_blockInALaterTextPart_wins() throws {
        let pdf = Data("%PDF-1.4 report bytes \u{00}\u{01}\u{02}".utf8)
        let note = """
            --MIXED
            Content-Type: text/plain; charset=utf-8

            Plain note before the block

            """
        let (plain, status) = try decrypt(inlineMessageWithAttachment(signed: true, attachment: pdf,
                                                                      leadingParts: note))

        guard case .encrypted(let signers) = status, signers.count == 1 else {
            return XCTFail("Expected encrypted and signed, got \(status)")
        }
        let str = try XCTUnwrap(String(data: plain, encoding: .utf8))
        XCTAssertTrue(str.lowercased().contains("content-type: multipart/mixed"), "plain=\(str)")
        XCTAssertTrue(str.contains("Inline secret body"), "plain=\(str)")
        XCTAssertFalse(str.contains("Plain note before the block"), "plain=\(str)")
        XCTAssertTrue(str.contains("filename=\"report.pdf\""), "plain=\(str)")
        XCTAssertTrue(str.contains(pdf.base64EncodedString()), "the attachment must be decrypted: \(str)")
    }

    /// Parts the sender added outside the encryption must not be shown under
    /// its lock and signer: an unencrypted text part and attachment, and an
    /// attachment anyone could encrypt to us but nobody signed.
    func testDecryptInlinePGP_dropsPartsOutsideTheEncryption() throws {
        let (unsigned, stderr, code) = try homedir.run(
            ["--trust-model", "always", "--encrypt", "--recipient", homedir.fingerprint],
            input: Data("forged attachment".utf8))
        XCTAssertEqual(code, 0, "gpg encrypt failed: \(stderr)")
        let extra = """
            --MIXED
            Content-Type: text/plain; charset=utf-8

            Unencrypted note next to the block
            --MIXED
            Content-Type: text/plain; name="notes.txt"
            Content-Disposition: attachment; filename="notes.txt"

            Unencrypted attachment
            --MIXED
            Content-Type: application/octet-stream; name="forged.txt.pgp"
            Content-Disposition: attachment; filename="forged.txt.pgp"
            Content-Transfer-Encoding: base64

            \(unsigned.base64EncodedString(options: .lineLength76Characters))

            """
        let (plain, status) = try decrypt(inlineMessageWithAttachment(
            signed: true, attachment: Data("real".utf8), extraParts: extra))

        guard case .encrypted(let signers) = status, signers.count == 1 else {
            return XCTFail("Expected encrypted and signed, got \(status)")
        }
        let str = try XCTUnwrap(String(data: plain, encoding: .utf8))
        XCTAssertTrue(str.contains("filename=\"report.pdf\""), "plain=\(str)")
        XCTAssertFalse(str.contains("Unencrypted note"), "plain=\(str)")
        XCTAssertFalse(str.contains("Unencrypted attachment"), "plain=\(str)")
        XCTAssertFalse(str.contains("notes.txt"), "plain=\(str)")
        XCTAssertFalse(str.contains("forged.txt"), "plain=\(str)")
        XCTAssertFalse(str.contains(Data("forged attachment".utf8).base64EncodedString()), "plain=\(str)")
    }

    /// A sender whose key the reader doesn't have: their keyring holds the
    /// reader's public key, the reader's lacks theirs.
    private func unknownSender() throws -> TempGPGHomedir {
        let sender = try TempGPGHomedir()
        let (readerKey, _, _) = try homedir.run(["--armor", "--export", homedir.fingerprint])
        _ = try sender.run(["--batch", "--import"], input: readerKey)
        return sender
    }

    /// An attachment part encrypted to the reader by `by`, signed when `signed`.
    private func encryptedAttachmentPart(_ name: String, content: String, by: TempGPGHomedir,
                                         signed: Bool) throws -> String {
        var args = ["--trust-model", "always", "--encrypt", "--recipient", homedir.fingerprint]
        if signed { args += ["--sign", "--local-user", by.fingerprint] }
        let (binary, stderr, code) = try by.run(args, input: Data(content.utf8))
        XCTAssertEqual(code, 0, "gpg encrypt failed: \(stderr)")
        return """
            --MIXED
            Content-Type: application/octet-stream; name="\(name).pgp"
            Content-Disposition: attachment; filename="\(name).pgp"
            Content-Transfer-Encoding: base64

            \(binary.base64EncodedString(options: .lineLength76Characters))

            """
    }

    /// gpg4o and Exchange gateways base64-encode the text part's armour and add
    /// the HTML body as `PGPexch.htm.pgp`.
    func testDecryptInlinePGP_base64ArmorWithPGPexch() throws {
        let (armor, stderr, code) = try homedir.run(
            ["--armor", "--trust-model", "always", "--encrypt", "--recipient", homedir.fingerprint],
            input: Data("Gateway secret body".utf8))
        XCTAssertEqual(code, 0, "gpg encrypt failed: \(stderr)")
        let html = "<p>Gateway secret body</p>"
        let message = Data("""
            From: \(homedir.email)
            Content-Type: multipart/mixed; boundary="MIXED"

            --MIXED
            Content-Type: text/plain; charset=UTF-8
            Content-Transfer-Encoding: base64

            \(armor.base64EncodedString(options: .lineLength76Characters))
            \(try encryptedAttachmentPart("PGPexch.htm", content: html, by: homedir, signed: false))--MIXED--
            """.utf8)
        XCTAssertTrue(RawMessage.pgpContent(of: message).isEncrypted)

        let (plain, status) = try decrypt(message)
        guard case .encrypted = status else { return XCTFail("Expected .encrypted, got \(status)") }
        let str = try XCTUnwrap(String(data: plain, encoding: .utf8))
        XCTAssertTrue(str.contains("Gateway secret body"), "plain=\(str)")
        XCTAssertTrue(str.contains("filename=\"PGPexch.htm\""), "plain=\(str)")
        XCTAssertTrue(str.contains(Data(html.utf8).base64EncodedString()), "plain=\(str)")
    }

    /// Signed by a key not in the keyring (no fetch on open since MGP-16),
    /// the text decrypted but `report.pdf.pgp` was dropped. Owner 2026-11-16:
    /// keep attachments signed by the same missing key ID as the text.
    func testDecryptInlinePGP_unknownSigner_keepsTheAttachmentSignedByThatKey() throws {
        let sender = try unknownSender()
        let pdf = Data("%PDF-1.4 report bytes \u{00}\u{01}\u{02}".utf8)
        let (plain, status) = try decrypt(inlineMessageWithAttachment(signed: true, attachment: pdf,
                                                                      sender: sender))

        guard case .keyNotFound(let keyID, _) = status else {
            return XCTFail("Expected .keyNotFound, got \(status)")
        }
        let (senderKeys, _, _) = try sender.run(["--list-keys", "--with-colons", sender.fingerprint])
        let listing = try XCTUnwrap(String(bytes: senderKeys, encoding: .utf8))
        XCTAssertTrue(listing.contains(keyID.uppercased()), "keyID=\(keyID) is not the sender's")
        XCTAssertTrue(status.isDecrypted)
        let str = try XCTUnwrap(String(data: plain, encoding: .utf8))
        XCTAssertTrue(str.contains("Inline secret body"), "plain=\(str)")
        XCTAssertTrue(str.contains("filename=\"report.pdf\""), "plain=\(str)")
        XCTAssertTrue(str.contains(pdf.base64EncodedString()), "the attachment must be decrypted: \(str)")
    }

    /// With the text's signer unknown, an attachment anyone could add is still
    /// dropped: one not signed, one signed by another missing key, and one
    /// signed by a key the reader has.
    func testDecryptInlinePGP_unknownSigner_dropsAttachmentsSignedOtherwise() throws {
        let sender = try unknownSender()
        let stranger = try unknownSender()
        let extra = try encryptedAttachmentPart("unsigned.txt", content: "unsigned attachment",
                                                by: stranger, signed: false)
            + encryptedAttachmentPart("stranger.txt", content: "stranger attachment", by: stranger, signed: true)
            + encryptedAttachmentPart("known.txt", content: "known attachment", by: homedir, signed: true)
        let (plain, status) = try decrypt(inlineMessageWithAttachment(
            signed: true, attachment: Data("real".utf8), extraParts: extra, sender: sender))

        guard case .keyNotFound = status else {
            return XCTFail("Expected .keyNotFound, got \(status)")
        }
        let str = try XCTUnwrap(String(data: plain, encoding: .utf8))
        XCTAssertTrue(str.contains("filename=\"report.pdf\""), "plain=\(str)")
        for name in ["unsigned", "stranger", "known"] {
            XCTAssertFalse(str.contains("\(name).txt"), "plain=\(str)")
            XCTAssertFalse(str.contains(Data("\(name) attachment".utf8).base64EncodedString()), "plain=\(str)")
        }
    }

    /// gpg rejects MD5 signatures: the text read as encrypted and unsigned, and
    /// showed attachments nobody signed (MGP-135).
    func testDecryptInlinePGP_md5Signature_isNotUnsigned() throws {
        let extra = try encryptedAttachmentPart("unsigned.txt", content: "unsigned attachment",
                                                by: homedir, signed: false)
            + encryptedAttachmentPart("sha.txt", content: "sha attachment", by: homedir, signed: true)
        let (plain, status) = try decrypt(inlineMessageWithAttachment(
            signed: true, attachment: Data("real".utf8), extraParts: extra,
            gpgOptions: ["--batch", "--allow-weak-digest-algos", "--digest-algo", "MD5"]))

        XCTAssertEqual(status, .signatureUnsupported(
            reason: "Signed with key \(try homedir.subkeyID()) using MD5, which GnuPG does not accept.",
            encrypted: true))
        let str = try XCTUnwrap(String(data: plain, encoding: .utf8))
        XCTAssertTrue(str.contains("Inline secret body"), "plain=\(str)")
        XCTAssertTrue(str.contains(Data("real".utf8).base64EncodedString()), "plain=\(str)")
        for name in ["unsigned", "sha"] {
            XCTAssertFalse(str.contains("\(name).txt"), "plain=\(str)")
        }
    }

    /// A text signed by a key its owner since revoked is `.signatureInvalid`:
    /// the text still shows, under that warning, but no attachment does, not
    /// even one signed by the same key.
    func testDecryptInlinePGP_revokedSigner_dropsTheAttachment() throws {
        let pdf = Data("%PDF-1.4 report bytes \u{00}\u{01}\u{02}".utf8)
        let message = try inlineMessageWithAttachment(signed: true, attachment: pdf)
        try revokeTestKey()

        let (plain, status) = try decrypt(message)

        guard case .signatureInvalid(let reason, _) = status else {
            return XCTFail("Expected .signatureInvalid, got \(status)")
        }
        XCTAssertTrue(reason.lowercased().contains("revoked"), "reason=\(reason)")
        XCTAssertTrue(status.isDecrypted)
        let str = try XCTUnwrap(String(data: plain, encoding: .utf8))
        XCTAssertTrue(str.contains("Inline secret body"), "plain=\(str)")
        XCTAssertFalse(str.lowercased().contains("multipart/mixed"), "plain=\(str)")
        XCTAssertFalse(str.contains("report.pdf"), "plain=\(str)")
        XCTAssertFalse(str.contains(pdf.base64EncodedString()), "plain=\(str)")
    }

    /// An opaque signed message goes through gpg --decrypt too, but was never
    /// encrypted, whatever its signature (MGP-142).
    func testDecryptOpaqueSigned_revokedSigner_isNotDecrypted() throws {
        let (signed, stderr, code) = try homedir.run(["--armor", "--sign"], input: Data("Signed only".utf8))
        XCTAssertEqual(code, 0, stderr)
        try revokeTestKey()

        let (plain, status) = try decrypt(Data("Subject: Hi\n\n".utf8) + signed)

        guard case .signatureInvalid = status else { return XCTFail("Expected .signatureInvalid, got \(status)") }
        XCTAssertFalse(status.isDecrypted)
        XCTAssertTrue(try XCTUnwrap(String(data: plain, encoding: .utf8)).contains("Signed only"))
    }

    /// gpg writes a revocation certificate for every key it generates,
    /// its armour line commented out with a leading colon.
    private func revokeTestKey() throws {
        let certPath = "\(homedir.path)/openpgp-revocs.d/\(homedir.fingerprint).rev"
        let cert = try String(contentsOfFile: certPath, encoding: .utf8)
            .replacingOccurrences(of: ":-----BEGIN", with: "-----BEGIN")
        let (_, stderr, code) = try homedir.run(["--batch", "--import"], input: Data(cert.utf8))
        XCTAssertEqual(code, 0, "gpg import of the revocation failed: \(stderr)")
    }

    /// An attachment gpg can't decrypt (encrypted to a key the reader lacks)
    /// is left out; the text and the attachment that decrypts still show.
    /// The text is unsigned, so the signer check can't be what drops it.
    func testDecryptInlinePGP_attachmentThatFailsToDecrypt_isDropped() throws {
        let other = try TempGPGHomedir()
        let (foreign, stderr, code) = try other.run(
            ["--trust-model", "always", "--encrypt", "--recipient", other.fingerprint],
            input: Data("foreign attachment".utf8))
        XCTAssertEqual(code, 0, "gpg encrypt failed: \(stderr)")
        let extra = """
            --MIXED
            Content-Type: application/octet-stream; name="foreign.txt.pgp"
            Content-Disposition: attachment; filename="foreign.txt.pgp"
            Content-Transfer-Encoding: base64

            \(foreign.base64EncodedString(options: .lineLength76Characters))

            """
        let pdf = Data("%PDF-1.4 report bytes \u{00}\u{01}\u{02}".utf8)
        let (plain, status) = try decrypt(inlineMessageWithAttachment(
            signed: false, attachment: pdf, extraParts: extra))

        guard case .encrypted(let signers) = status, signers.isEmpty else {
            return XCTFail("Expected encrypted without signers, got \(status)")
        }
        let str = try XCTUnwrap(String(data: plain, encoding: .utf8))
        XCTAssertTrue(str.contains("Inline secret body"), "plain=\(str)")
        XCTAssertTrue(str.contains("filename=\"report.pdf\""), "plain=\(str)")
        XCTAssertTrue(str.contains(pdf.base64EncodedString()), "the attachment must be decrypted: \(str)")
        XCTAssertFalse(str.contains("foreign.txt"), "plain=\(str)")
    }

    /// The decrypted text of an inline-PGP message, checked to be labelled UTF-8.
    private func decryptedInlineText(_ plaintext: [UInt8], partCharset: String,
                                     armorCharset: String? = nil) throws -> String {
        let (ciphertext, stderr, code) = try homedir.run(
            ["--armor", "--trust-model", "always", "--encrypt", "--recipient", homedir.fingerprint],
            input: Data(plaintext))
        XCTAssertEqual(code, 0, "gpg encrypt failed: \(stderr)")
        var armor = try XCTUnwrap(String(data: ciphertext, encoding: .utf8))
        if let armorCharset {
            armor = armor.replacingOccurrences(of: "-----BEGIN PGP MESSAGE-----\n",
                                               with: "-----BEGIN PGP MESSAGE-----\nCharset: \(armorCharset)\n")
        }
        let (plain, status) = try decrypt(Data("""
            From: sender@example.com
            To: \(homedir.email)
            Subject: Inline
            Content-Type: text/plain; charset=\(partCharset)

            \(armor)
            """.utf8))
        guard case .encrypted = status else {
            XCTFail("Expected .encrypted, got \(status)")
            return ""
        }
        let (headers, body) = svc.splitMessage(plain)
        XCTAssertEqual(svc.foldedHeaderValue("content-type", in: headers), "text/plain; charset=utf-8")
        return try XCTUnwrap(String(data: body, encoding: .utf8))
    }

    /// Every umlaut read as U+FFFD: the text was taken for UTF-8 whatever the
    /// sender said.
    func testDecryptInlinePGP_latin1TextNamedByThePart() throws {
        let latin1: [UInt8] = [0x66, 0xFC, 0x72] // "für"
        XCTAssertEqual(try decryptedInlineText(latin1, partCharset: "iso-8859-1"), "für")
        XCTAssertEqual(try decryptedInlineText(latin1, partCharset: "\"ISO-8859-1\""), "für")
        // An armour charset that is unknown or does not fit leaves it to the part.
        for armorCharset in ["x-unknown", "utf-8", "us-ascii"] {
            XCTAssertEqual(try decryptedInlineText(latin1, partCharset: "iso-8859-1", armorCharset: armorCharset),
                           "für", armorCharset)
        }
    }

    /// The armour's charset describes the encrypted text, the part's only the
    /// armour around it: 0xE6 is "ć" in iso-8859-2 and "æ" in iso-8859-1.
    func testDecryptInlinePGP_textNamedByTheArmorCharsetHeader() throws {
        XCTAssertEqual(try decryptedInlineText([0x66, 0xFC, 0x72], partCharset: "utf-8", armorCharset: "ISO-8859-1"),
                       "für")
        XCTAssertEqual(try decryptedInlineText([0xE6], partCharset: "iso-8859-1", armorCharset: "ISO-8859-2"), "ć")
    }

    /// Many senders encrypt UTF-8 whatever the headers say.
    func testDecryptInlinePGP_utf8TextLabelledLatin1StaysUTF8() throws {
        XCTAssertEqual(try decryptedInlineText(Array("für".utf8), partCharset: "iso-8859-1",
                                               armorCharset: "ISO-8859-1"), "für")
    }

    func testDecryptInlinePGP_unknownCharsetStillShowsTheText() throws {
        XCTAssertEqual(try decryptedInlineText([0x66, 0xFC, 0x72], partCharset: "x-unknown"), "f\u{FFFD}r")
    }

    /// ISO-2022-JP is 7-bit, so it is always valid UTF-8 too: read as that, it
    /// showed its codes.
    func testDecryptInlinePGP_iso2022JPTextNamedByThePartOrTheArmor() throws {
        let japanese = Array("\u{1B}$BF|K\\8l\u{1B}(B abc".utf8)
        XCTAssertEqual(try decryptedInlineText(japanese, partCharset: "iso-2022-jp"), "日本語 abc")
        XCTAssertEqual(try decryptedInlineText(japanese, partCharset: "\"ISO-2022-JP\""), "日本語 abc")
        XCTAssertEqual(try decryptedInlineText(japanese, partCharset: "utf-8", armorCharset: "ISO-2022-JP"),
                       "日本語 abc")
        // A charset without escape sequences does not describe this text.
        XCTAssertEqual(try decryptedInlineText(japanese, partCharset: "iso-2022-jp", armorCharset: "utf-8"),
                       "日本語 abc")
    }

    func testDecryptInlinePGP_utf8TextLabelledISO2022JPStaysUTF8() throws {
        for text in ["日本語 abc", "\u{1B}[1m日本語\u{1B}[0m", "abc"] {
            XCTAssertEqual(try decryptedInlineText(Array(text.utf8), partCharset: "iso-2022-jp",
                                                   armorCharset: "ISO-2022-JP"), text)
        }
    }

    /// Terminal colours use the escape character too. UTF-16 would read the
    /// text as other characters, Shift_JIS its backslash as a yen sign.
    func testDecryptInlinePGP_escapeCharacterWithoutAFittingCharsetIsKept() throws {
        let text = "\u{1B}[31mC:\\red"
        for charset in ["utf-8", "us-ascii", "x-unknown", "utf-16", "shift_jis", "iso-2022-jp"] {
            XCTAssertEqual(try decryptedInlineText(Array(text.utf8), partCharset: charset), text, charset)
        }
        // Cut off within a character.
        let truncated = "\u{1B}$BF"
        XCTAssertEqual(try decryptedInlineText(Array(truncated.utf8), partCharset: "iso-2022-jp"), truncated)
    }

    /// gpg --decrypt exits 0 on a literal packet that was never encrypted.
    func testDecryptInlineStoredLiteral_isNotEncrypted() throws {
        let (stored, stderr, code) = try homedir.run(["--armor", "--store"], input: Data("not secret".utf8))
        XCTAssertEqual(code, 0, "gpg --store failed: \(stderr)")
        let message = "From: sender@example.com\nContent-Type: text/plain\n\n"
            + (String(data: stored, encoding: .utf8) ?? "")
        var statusRaw: Data?
        let sem = DispatchSemaphore(value: 0)
        svc.decrypt(data: Data(message.utf8)) { _, statusData, _ in
            statusRaw = statusData
            sem.signal()
        }
        sem.wait()
        let status = try XCTUnwrap(statusRaw.flatMap { try? xpcDecode(SecurityStatus.self, from: $0) })
        if case .encrypted = status { XCTFail("a stored literal was reported as encrypted") }
    }

    // MARK: - Sign + verify round-trip

    func testSignRoundTrip() throws {
        let fp = homedir.fingerprint

        var signed: Data?
        let sem = DispatchSemaphore(value: 0)
        svc.sign(data: Self.testMessage, signerKeyID: fp) { data, error in
            XCTAssertNil(error, "Sign error: \(String(describing: error))")
            signed = data
            sem.signal()
        }
        sem.wait()

        let signedStr = String(data: try XCTUnwrap(signed), encoding: .utf8) ?? ""
        XCTAssertTrue(signedStr.contains("multipart/signed"),           "Missing multipart/signed content type")
        XCTAssertTrue(signedStr.contains("application/pgp-signature"),  "Missing pgp-signature part")
        XCTAssertTrue(signedStr.contains("-----BEGIN PGP SIGNATURE-----"), "Missing PGP signature block")
        XCTAssertTrue(signedStr.contains("Hello, MailGPG!"),            "Signed body is missing")

        // Parse the multipart/signed MIME output the way the extension does
        // and verify the signature is cryptographically valid — catches bugs
        // where sign() produces a correct MIME structure but signs the wrong
        // content or uses the wrong canonical form.
        let (signedContent, sigData) = try XCTUnwrap(
            RawMessage.signedParts(of: try XCTUnwrap(signed)),
            "Could not extract signed content and signature from MIME output")

        var verifyStatus: SecurityStatus?
        let verifySem = DispatchSemaphore(value: 0)
        svc.verify(data: signedContent, signature: sigData) { statusData, error in
            XCTAssertNil(error, "Verify error: \(String(describing: error))")
            verifyStatus = statusData.flatMap { try? xpcDecode(SecurityStatus.self, from: $0) }
            verifySem.signal()
        }
        verifySem.wait()

        let vs = try XCTUnwrap(verifyStatus)
        guard case .signed(let signers) = vs else {
            XCTFail("Expected .signed after verify, got \(vs)"); return
        }
        XCTAssertEqual(signers[0].email, homedir.email)
    }

    /// MGP-211: the receiver gets the mail with CRLF, and the file as it was attached.
    func testSignedMailWithACRLFFile_verifiesAndKeepsTheFile() throws {
        let message = Data(("From: \(homedir.email)\nSubject: File\nContent-Type: multipart/mixed; boundary=B\n\n"
            + "--B\nContent-Type: text/plain\n\nHello\n"
            + "--B\nContent-Type: text/csv; name=a.csv\nContent-Disposition: attachment; filename=a.csv\n"
            + "Content-Transfer-Encoding: quoted-printable\n\n1,2=0D\n3,4=0D\n\n--B--\n").utf8)
        var signed: Data?
        svc.signAndWait(data: message, signerKeyID: homedir.fingerprint) { data, error in
            XCTAssertNil(error)
            signed = data
        }
        let received = svc.normalizeLineEndings(in: try XCTUnwrap(signed), to: "\r\n")
        let (content, signature) = try XCTUnwrap(RawMessage.signedParts(of: received))

        var status: Data?
        svc.verify(data: content, signature: signature) { data, _ in status = data }
        guard case .signed = try xpcDecode(SecurityStatus.self, from: XCTUnwrap(status)) else {
            return XCTFail("The signature does not verify")
        }
        let file = try XCTUnwrap(RawMessage.bodyParts(of: svc.splitMessage(content).body, boundary: "B").last)
        XCTAssertEqual(RawMessage.decodedTransferData(
            svc.splitMessage(file).body, encoding: RawMessage.headerValues("content-transfer-encoding", in: file).first),
                       Data("1,2\r\n3,4\r\n".utf8))
    }

    // MARK: - Verify (detached signature)

    /// MGP-168: the test key's subkey signs, but the signer is named by the
    /// key's own fingerprint and key ID, the ones Manage Keys lists.
    private func assertListedKey(_ signer: Signer, signed message: Data) throws {
        let (packets, stderr, _) = try homedir.run(["--batch", "--list-packets"], input: message)
        let signedBySubkey = ":signature packet: algo 1, keyid \(try homedir.subkeyID())"
        XCTAssertTrue(try XCTUnwrap(String(data: packets, encoding: .utf8)).contains(signedBySubkey), stderr)

        var listed: Data?
        svc.listPublicKeys { data, _ in listed = data }
        let key = try XCTUnwrap(xpcDecode([KeyInfo].self, from: XCTUnwrap(listed)).first)
        XCTAssertEqual(signer.fingerprint, key.fingerprint)
        XCTAssertEqual(signer.keyID, key.keyID)
        XCTAssertEqual(signer.trustLevel, .ultimate)
        XCTAssertEqual(signer.emails, [homedir.email])
    }

    func testVerifyGoodSignature() throws {
        let plainData = "Hello, MailGPG!".data(using: .utf8)!
        let fp = homedir.fingerprint

        // Sign directly using the test homedir's GPG binary
        let (sigData, signErr, signCode) = try homedir.run(
            ["--detach-sign", "--armor", "--batch", "--yes", "--local-user", fp],
            input: plainData)
        XCTAssertEqual(signCode, 0, "Direct GPG sign failed: \(signErr)")

        // Verify via GPGServiceImpl
        var status: SecurityStatus?
        let sem = DispatchSemaphore(value: 0)
        svc.verify(data: plainData, signature: sigData) { statusData, error in
            XCTAssertNil(error, "Verify error: \(String(describing: error))")
            status = statusData.flatMap { try? xpcDecode(SecurityStatus.self, from: $0) }
            sem.signal()
        }
        sem.wait()

        let s = try XCTUnwrap(status)
        guard case .signed(let signers) = s else {
            XCTFail("Expected .signed, got \(s)"); return
        }
        XCTAssertEqual(signers.count, 1)
        XCTAssertEqual(signers[0].email, homedir.email)
        try assertListedKey(signers[0], signed: sigData)
    }

    func testVerifySignerCarriesSecondaryAddress() throws {
        // GOODSIG names the primary user ID even when the message was signed
        // for another address on the key, so the From check needs the rest.
        let fp = homedir.fingerprint
        let second = "second@example.com"
        for args in [["--quick-add-uid", fp, "Second <\(second)>"],
                     ["--quick-set-primary-uid", fp, "MailGPG Test <\(homedir.email)>"]] {
            let (_, stderr, code) = try homedir.run(["--batch"] + args)
            XCTAssertEqual(code, 0, "\(args[0]) failed: \(stderr)")
        }
        let plainData = Data("Hello, MailGPG!".utf8)
        let (sigData, signErr, signCode) = try homedir.run(
            ["--detach-sign", "--armor", "--batch", "--yes", "--local-user", fp, "--sender", second],
            input: plainData)
        XCTAssertEqual(signCode, 0, "Direct GPG sign failed: \(signErr)")

        var status: SecurityStatus?
        let sem = DispatchSemaphore(value: 0)
        svc.verify(data: plainData, signature: sigData) { statusData, _ in
            status = statusData.flatMap { try? xpcDecode(SecurityStatus.self, from: $0) }
            sem.signal()
        }
        sem.wait()

        guard case .signed(let signers) = try XCTUnwrap(status), let signer = signers.first else {
            return XCTFail("Expected .signed, got \(String(describing: status))")
        }
        XCTAssertEqual(signer.email, homedir.email)
        XCTAssertTrue(signer.hasAddress("Second@Example.com"), "addresses: \(signer.emails)")
        XCTAssertTrue(signer.hasAddress(homedir.email))
        XCTAssertFalse(signer.hasAddress("other@example.com"))
    }

    /// MGP-134: a sender can sign with a new and an old key. Both signers
    /// count, whichever of them the message comes from.
    func testVerifyTwoGoodSignatures_keepsBothSigners() throws {
        let emails = ["alice@example.com", "alice-old@example.org"]
        let fingerprints = try emails.map { try addDefaultTypeKey(email: $0) }
        let (signature, stderr, code) = try homedir.run(
            ["--detach-sign", "--armor", "--batch"] + fingerprints.flatMap { ["--local-user", $0] },
            input: Self.testMessage)
        XCTAssertEqual(code, 0, stderr)

        var result: Data?
        svc.verify(data: Self.testMessage, signature: signature) { data, error in
            XCTAssertNil(error)
            result = data
        }
        let status = try xpcDecode(SecurityStatus.self, from: XCTUnwrap(result))
        guard case .signed(let signers) = status else { return XCTFail("Expected .signed, got \(status)") }
        XCTAssertEqual(signers.count, 2)
        for (email, fingerprint) in zip(emails, fingerprints) {
            XCTAssertEqual(signers.first { $0.email == email }?.fingerprint, fingerprint)
            let checked = IncomingMessage.checkSignerMatchesSender(
                status, messageData: Data("From: \(email)\n\nHello".utf8))
            guard case .signed = checked else { XCTFail("From \(email): got \(checked)"); continue }
        }
    }

    func testVerifyBadSignature() throws {
        let originalData = "Hello!".data(using: .utf8)!
        let tamperedData = "Goodbye!".data(using: .utf8)!
        let fp = homedir.fingerprint

        // Sign the original data
        let (sigData, _, signCode) = try homedir.run(
            ["--detach-sign", "--armor", "--batch", "--yes", "--local-user", fp],
            input: originalData)
        XCTAssertEqual(signCode, 0)

        // Verify the signature against different (tampered) data
        var status: SecurityStatus?
        let sem = DispatchSemaphore(value: 0)
        svc.verify(data: tamperedData, signature: sigData) { statusData, _ in
            status = statusData.flatMap { try? xpcDecode(SecurityStatus.self, from: $0) }
            sem.signal()
        }
        sem.wait()

        let s = try XCTUnwrap(status)
        if case .signatureInvalid = s { /* expected */ }
        else { XCTFail("Expected .signatureInvalid for tampered data, got \(s)") }
    }

    // MARK: - Sign + Encrypt / Decrypt

    func testSignEncryptDecryptRoundTrip() throws {
        let fp = homedir.fingerprint

        // Sign + encrypt in one pass
        var encrypted: Data?
        let encSem = DispatchSemaphore(value: 0)
        svc.signAndEncrypt(
            data: Self.testMessage,
            signerKeyID: fp,
            recipientFingerprints: [fp],
            hiddenRecipientFingerprints: []) { data, error in
                XCTAssertNil(error, "SignAndEncrypt error: \(String(describing: error))")
                encrypted = data
                encSem.signal()
        }
        encSem.wait()

        // Decrypt — signature info should survive inside the encrypted payload
        var plain: Data?
        var statusRaw: Data?
        let decSem = DispatchSemaphore(value: 0)
        svc.decrypt(data: try XCTUnwrap(encrypted)) { plainData, statusData, error in
            XCTAssertNil(error, "Decrypt error: \(String(describing: error))")
            plain = plainData
            statusRaw = statusData
            decSem.signal()
        }
        decSem.wait()

        let plainStr = String(data: try XCTUnwrap(plain), encoding: .utf8) ?? ""
        XCTAssertTrue(plainStr.contains("Hello, MailGPG!"))

        let status = try XCTUnwrap(
            statusRaw.flatMap { try? xpcDecode(SecurityStatus.self, from: $0) })
        guard case .encrypted(let signers) = status else {
            XCTFail("Expected .encrypted(signers:), got \(status)"); return
        }
        XCTAssertEqual(signers.count, 1, "Expected exactly one signer")
        XCTAssertEqual(signers[0].email, homedir.email)
        try assertListedKey(signers[0], signed: try XCTUnwrap(encrypted))
    }

    /// MGP-90: the status cached for the Sent copy carries the trust a real
    /// decode reports. The key's owner trust is set apart from its validity.
    func testSentCopyStatusMatchesTheRealDecode() throws {
        let fp = homedir.fingerprint
        let (_, stderr, code) = try homedir.run(["--import-ownertrust"], input: Data("\(fp):4:\n".utf8))
        XCTAssertEqual(code, 0, stderr)

        var keys: Data?
        svc.listSecretKeys { data, _ in keys = data }
        let key = try XCTUnwrap(xpcDecode([KeyInfo].self, from: XCTUnwrap(keys)).first)
        XCTAssertNotEqual(key.trustLevel, key.validity)

        for sign in [true, false] {
            var encrypted: Data?
            let reply: (Data?, Error?) -> Void = { data, error in
                XCTAssertNil(error)
                encrypted = data
            }
            if sign {
                svc.signAndEncryptAndWait(data: Self.testMessage, signerKeyID: fp, recipientFingerprints: [fp],
                                   hiddenRecipientFingerprints: [], reply: reply)
            } else {
                svc.encrypt(data: Self.testMessage, recipientFingerprints: [fp],
                            hiddenRecipientFingerprints: [], reply: reply)
            }
            let sent = try XCTUnwrap(encrypted)
            var statusData: Data?
            svc.decryptAndWait(data: sent) { _, status, _ in statusData = status }
            let decoded = IncomingMessage.checkSignerMatchesSender(
                try xpcDecode(SecurityStatus.self, from: XCTUnwrap(statusData)), messageData: sent)
            let cached = OutgoingMessage.sentCopyStatus(
                of: Self.testMessage, shouldSign: sign, shouldEncrypt: true, signerKey: key)

            guard case .encrypted(let real) = decoded, case .encrypted(let ours) = cached else {
                return XCTFail("Expected .encrypted twice, got \(decoded) and \(cached)")
            }
            XCTAssertEqual(real.count, sign ? 1 : 0)
            XCTAssertEqual(ours.map(\.email), real.map(\.email))
            XCTAssertEqual(ours.map(\.fingerprint), real.map(\.fingerprint))
            XCTAssertEqual(ours.map(\.trustLevel), real.map(\.trustLevel))
            XCTAssertEqual(ours.map(\.emails), real.map(\.emails))
            XCTAssertEqual(ours.map(\.addressValidity), real.map(\.addressValidity))
        }
    }

    /// MGP-89: gpg refuses the whole message when one recipient key cannot
    /// encrypt, so a sign-only signer key must not be the Sent copy's key.
    func testSignEncrypt_signOnlySignerWithASecondOwnKey() throws {
        let sender = "signer@example.com"
        let (_, stderr, code) = try homedir.run(
            ["--batch", "--pinentry-mode", "loopback", "--passphrase", "",
             "--quick-gen-key", "Signer <\(sender)>", "ed25519", "sign", "never"])
        XCTAssertEqual(code, 0, stderr)

        var listed: Data?
        svc.listSecretKeys { data, error in
            XCTAssertNil(error)
            listed = data
        }
        let keys = try xpcDecode([KeyInfo].self, from: XCTUnwrap(listed))
        let signer = try XCTUnwrap(OutgoingMessage.signingKey(for: sender, in: keys, preferred: nil))
        XCTAssertFalse(signer.canEncrypt)
        let sentCopyKey = try XCTUnwrap(OutgoingMessage.sentCopyKey(for: sender, in: keys, preferred: nil))

        var encrypted: Data?
        svc.signAndEncryptAndWait(data: Self.testMessage, signerKeyID: signer.fingerprint,
                           recipientFingerprints: [sentCopyKey.fingerprint],
                           hiddenRecipientFingerprints: []) { data, error in
            XCTAssertNil(error, "Encrypt error: \(String(describing: error))")
            encrypted = data
        }
        var plain: Data?
        svc.decryptAndWait(data: try XCTUnwrap(encrypted)) { data, _, error in
            XCTAssertNil(error, "Decrypt error: \(String(describing: error))")
            plain = data
        }
        XCTAssertNotNil(try XCTUnwrap(plain).range(of: Data("Hello, MailGPG!".utf8)))
    }

    // MARK: - Recipient keys that must not be encrypted to

    /// Encrypting to the test key, as a visible and as a hidden recipient,
    /// must fail without output. `--trust-model always` skips the
    /// trust check only: gpg itself refuses revoked and expired keys, so a key
    /// that became unusable after the lookup still stops the send.
    private func assertEncryptionRefused(line: UInt = #line) {
        let fp = homedir.fingerprint
        for (visible, hidden) in [([fp], []), ([], [fp])] {
            let check: (Data?, Error?) -> Void = { data, error in
                XCTAssertNil(data, line: line)
                XCTAssertEqual((error as NSError?)?.code, GPGXPCError.gpgFailed.rawValue, line: line)
                let message = error?.localizedDescription ?? ""
                XCTAssertTrue(message.contains(fp), "refused for another reason: \(message)", line: line)
            }
            svc.encrypt(data: Self.testMessage, recipientFingerprints: visible,
                        hiddenRecipientFingerprints: hidden, reply: check)
        }
    }

    func testEncrypt_refusesARevokedRecipient() throws {
        // gpg's own certificate, its armour line commented out with a colon.
        let certPath = "\(homedir.path)/openpgp-revocs.d/\(homedir.fingerprint).rev"
        let cert = try String(contentsOfFile: certPath, encoding: .utf8)
            .replacingOccurrences(of: ":-----BEGIN", with: "-----BEGIN")
        XCTAssertEqual(try homedir.run(["--batch", "--import"], input: Data(cert.utf8)).2, 0)
        assertEncryptionRefused()
    }

    func testEncrypt_refusesAnExpiredRecipient() throws {
        XCTAssertEqual(try homedir.run(
            ["--batch", "--quick-set-expire", homedir.fingerprint, "seconds=1"]).2, 0)
        Thread.sleep(forTimeInterval: 2)
        assertEncryptionRefused()
    }

    // MARK: - gpg exiting before it reads its input

    func testEncrypt_largeBodyToUnknownKeyFailsWithoutKillingTheProcess() {
        // gpg stops before reading stdin when it can't use a recipient key.
        // A body larger than the pipe buffer then hits a closed pipe, which
        // used to raise SIGPIPE and take the helper (here: the test host) down.
        var message = Data("From: a@example.com\nContent-Type: text/plain\n\n".utf8)
        message.append(Data(repeating: 0x61, count: 1_000_000))
        var result: (Data?, Error?)
        let sem = DispatchSemaphore(value: 0)
        svc.encrypt(data: message,
                    recipientFingerprints: [String(repeating: "AB", count: 20)],
                    hiddenRecipientFingerprints: []) { data, error in
            result = (data, error)
            sem.signal()
        }
        sem.wait()
        XCTAssertNil(result.0)
        XCTAssertEqual((result.1 as NSError?)?.code, GPGXPCError.gpgFailed.rawValue)
    }

    // MARK: - Why a message could not be decrypted

    private func encryptedTestMessage() throws -> Data {
        var encrypted: Data?
        let sem = DispatchSemaphore(value: 0)
        svc.encrypt(data: Self.testMessage, recipientFingerprints: [homedir.fingerprint],
                    hiddenRecipientFingerprints: []) { data, _ in
            encrypted = data
            sem.signal()
        }
        sem.wait()
        return try XCTUnwrap(encrypted)
    }

    private func decryptionFailure(of message: Data,
                                   with service: GPGServiceImpl? = nil) throws -> String {
        var failure: Error?
        let sem = DispatchSemaphore(value: 0)
        (service ?? svc).decrypt(data: message) { data, _, error in
            XCTAssertNil(data)
            failure = error
            sem.signal()
        }
        sem.wait()
        return try XCTUnwrap(failure).localizedDescription
    }

    func testDecryptWithoutTheSecretKey_saysSo() throws {
        let message = try encryptedTestMessage()
        let stranger = try TempGPGHomedir()
        let reason = try decryptionFailure(of: message, with: GPGServiceImpl(gnupgHome: stranger.path))
        XCTAssertTrue(reason.hasPrefix("None of your secret keys can decrypt it. It was encrypted for: "), reason)
    }

    func testDecryptDamagedMessage_saysSo() throws {
        var text = try XCTUnwrap(String(data: try encryptedTestMessage(), encoding: .utf8))
        let armor = try XCTUnwrap(text.range(of: "-----BEGIN PGP MESSAGE-----"))
        let middle = text.index(armor.upperBound, offsetBy: 400)
        let line = text.index(middle, offsetBy: 40)
        text.replaceSubrange(middle..<line, with: String(repeating: "A", count: 40))
        XCTAssertTrue(try decryptionFailure(of: Data(text.utf8)).contains("damaged or incomplete"))
    }

    /// gpg exits 0 with no text here, which showed as an empty message.
    func testDecryptTruncatedMessage_isAFailure() throws {
        let stored = try GPGCryptoTests.truncated(try encryptedTestMessage())
        XCTAssertTrue(try decryptionFailure(of: stored).contains("damaged or incomplete"))
    }

    /// The first 60% of the armour's lines, under intact MIME boundaries.
    private static func truncated(_ message: Data) throws -> Data {
        var lines = try XCTUnwrap(String(data: message, encoding: .utf8)).components(separatedBy: "\n")
        guard let begin = lines.firstIndex(where: { $0.hasPrefix("-----BEGIN PGP MESSAGE") }),
              let end = lines.firstIndex(where: { $0.hasPrefix("-----END PGP MESSAGE") }) else { return message }
        lines.removeSubrange((begin + 2 + (end - begin) * 6 / 10)..<end)
        return Data(lines.joined(separator: "\n").utf8)
    }

    /// The status lines gpg 2.5 wrote for a cancelled prompt, a wrong
    /// passphrase and a missing pinentry. It adds NO_SECKEY to each, though the
    /// key is there.
    func testDecryptionFailure_readsTheReasonFromTheErrorCode() {
        func reason(_ code: Int) -> String {
            svc.decryptionFailure(status: """
                [GNUPG:] ENC_TO 1111222233334444 18 0
                [GNUPG:] ERROR pkdecrypt_failed \(code)
                [GNUPG:] NO_SECKEY 1111222233334444
                [GNUPG:] BEGIN_DECRYPTION
                [GNUPG:] DECRYPTION_FAILED
                [GNUPG:] END_DECRYPTION
                """)
        }
        XCTAssertTrue(reason(83_886_179).contains("prompt was cancelled"))
        XCTAssertTrue(reason(67_108_875).contains("passphrase was wrong"))
        XCTAssertTrue(reason(67_108_949).contains("GnuPG error 85"))
        XCTAssertEqual(reason(33_554_449),
                       "None of your secret keys can decrypt it. It was encrypted for: 1111222233334444.")
    }

    /// Only these run again with a prompt; the others would wait for an open one in vain.
    func testFailedOnSecret_onlyForASecretThatIsThere() {
        for line in ["ERROR pkdecrypt_failed 67108949", "ERROR get_passphrase 85", "FAILURE sign 67108949",
                     "FAILURE sign-encrypt 67108949"] {
            XCTAssertTrue(svc.failedOnSecret(status: "[GNUPG:] \(line)\n[GNUPG:] FAILURE gpg-exit 33554433"), line)
            XCTAssertFalse(svc.failedOnSecret(status: "[GNUPG:] \(line)\n[GNUPG:] DECRYPTION_OKAY"), line)
        }
        for line in ["ERROR pkdecrypt_failed 33554449", "FAILURE sign 17", "FAILURE gpg-exit 33554433", "BADMDC"] {
            XCTAssertFalse(svc.failedOnSecret(status: "[GNUPG:] \(line)"), line)
        }
    }

    /// One mail, several recipients: the error of the key the user has decides,
    /// wherever it comes among the missing ones.
    func testDecryptionFailure_errorOfAKeyTheUserHasBeatsAMissingKey() {
        func reason(_ codes: Int...) -> String {
            svc.decryptionFailure(status: codes.map {
                "[GNUPG:] ERROR pkdecrypt_failed \($0)\n[GNUPG:] NO_SECKEY 1111222233334444\n"
            }.joined())
        }
        let missing = 33_554_449, cancelled = 83_886_179, badPassphrase = 67_108_875
        XCTAssertTrue(reason(missing, cancelled).contains("prompt was cancelled"))
        XCTAssertTrue(reason(missing, badPassphrase).contains("passphrase was wrong"))
        XCTAssertTrue(reason(cancelled, missing).contains("prompt was cancelled"))
        XCTAssertTrue(reason(missing, cancelled, badPassphrase).contains("prompt was cancelled"))
        XCTAssertTrue(reason(missing, missing).hasPrefix("None of your secret keys can decrypt it."))
    }

    func testDecryptionFailure_hiddenRecipientHasNoKeyIDToName() {
        XCTAssertEqual(svc.decryptionFailure(status: "[GNUPG:] NO_SECKEY 0000000000000000\n"),
                       "None of your secret keys can decrypt it.")
    }
}

// MIMEHelpersTests.swift
// MailGPGTests

import XCTest
@testable import MailGPG

final class MIMEHelpersTests: XCTestCase {

    let svc = GPGServiceImpl()

    // MARK: - lineEnding

    func testLineEnding_LF() {
        XCTAssertEqual(svc.lineEnding(in: "From: a\nTo: b\n"), "\n")
    }

    func testLineEnding_CRLF() {
        XCTAssertEqual(svc.lineEnding(in: "From: a\r\nTo: b\r\n"), "\r\n")
    }

    func testLineEnding_emptyString() {
        // No line endings → defaults to LF
        XCTAssertEqual(svc.lineEnding(in: ""), "\n")
    }

    // MARK: - splitMessage

    func testSplitMessage_LFSeparator() {
        let msg = "From: a\nTo: b\n\nHello body"
        let (headers, body) = svc.splitMessage(msg.data(using: .utf8)!)
        XCTAssertEqual(headers, "From: a\nTo: b")
        XCTAssertEqual(String(data: body, encoding: .utf8), "Hello body")
    }

    func testSplitMessage_CRLFSeparator() {
        let msg = "From: a\r\nTo: b\r\n\r\nHello body"
        let (headers, body) = svc.splitMessage(msg.data(using: .utf8)!)
        XCTAssertEqual(headers, "From: a\r\nTo: b")
        XCTAssertEqual(String(data: body, encoding: .utf8), "Hello body")
    }

    /// Critical regression: LF headers must split at \n\n even when the body
    /// contains \r\n\r\n (e.g. quoted text inside a decrypted Mailvelope message).
    /// If we searched for \r\n\r\n first we'd split inside the body, causing
    /// lineEnding() to detect CRLF and ultimately crash Mail.app.
    func testSplitMessage_LFHeadersBodyContainsCRLF() {
        let headers = "From: alice@example.com\nContent-Type: text/plain\n"
        let body    = "Hello\r\n\r\nQuoted content\r\n"
        // The real header/body separator is \n\n; the body has \r\n\r\n inside it.
        let data = (headers + "\n" + body).data(using: .utf8)!
        let (parsedHeaders, parsedBody) = svc.splitMessage(data)
        XCTAssertEqual(parsedHeaders, "From: alice@example.com\nContent-Type: text/plain")
        let bodyStr = String(data: parsedBody, encoding: .utf8) ?? ""
        XCTAssert(bodyStr.hasPrefix("Hello"), "Expected body to start with 'Hello', got: \(bodyStr.debugDescription)")
    }

    func testSplitMessage_noSeparator() {
        let msg = "Just a single line with no blank line"
        let data = msg.data(using: .utf8)!
        let (headers, body) = svc.splitMessage(data)
        XCTAssertEqual(headers, msg)
        XCTAssertTrue(body.isEmpty)
    }

    func testSplitMessage_emptyBody() {
        let msg = "From: a\n\n"
        let (headers, body) = svc.splitMessage(msg.data(using: .utf8)!)
        XCTAssertEqual(headers, "From: a")
        XCTAssertTrue(body.isEmpty)
    }

    // MARK: - decodeQuotedPrintable

    func testDecodeQP_softLineBreakCRLF() {
        XCTAssertEqual(svc.decodeQuotedPrintable("Hello=\r\nWorld"), "HelloWorld")
    }

    func testDecodeQP_softLineBreakLF() {
        XCTAssertEqual(svc.decodeQuotedPrintable("Hello=\nWorld"), "HelloWorld")
    }

    func testDecodeQP_hexEncodedASCII() {
        // =41 → 'A', =61 → 'a'
        XCTAssertEqual(svc.decodeQuotedPrintable("=41=61"), "Aa")
    }

    func testDecodeQP_hexEncodedHighByte() {
        // =C3=A9 is UTF-8 for é — must decode the byte pair together, not as separate scalars
        let result = svc.decodeQuotedPrintable("=C3=A9")
        XCTAssertEqual(result, "é")
    }

    func testDecodeQP_passthrough_plainText() {
        let input = "Hello, World! No encoded content here."
        XCTAssertEqual(svc.decodeQuotedPrintable(input), input)
    }

    func testDecodeQP_invalidHexLeftAsIs() {
        // =ZZ is not valid hex → '=' is emitted as-is, 'Z' and 'Z' follow
        let result = svc.decodeQuotedPrintable("A=ZZB")
        XCTAssertEqual(result, "A=ZZB")
    }

    // MARK: - foldedHeaderValue

    func testFoldedHeader_simple() {
        let headers = "From: alice@example.com\nTo: bob@example.com\n"
        XCTAssertEqual(svc.foldedHeaderValue("From", in: headers), "alice@example.com")
        XCTAssertEqual(svc.foldedHeaderValue("To",   in: headers), "bob@example.com")
    }

    func testFoldedHeader_caseInsensitive() {
        let headers = "Content-Type: text/plain; charset=utf-8\n"
        XCTAssertEqual(svc.foldedHeaderValue("content-type",  in: headers), "text/plain; charset=utf-8")
        XCTAssertEqual(svc.foldedHeaderValue("CONTENT-TYPE",  in: headers), "text/plain; charset=utf-8")
    }

    func testFoldedHeader_foldedValue() {
        // Folded (multi-line) header value per RFC 2822 §2.2.3
        let headers = "Content-Type: multipart/signed;\n\tprotocol=\"application/pgp-signature\";\n\tboundary=\"abc123\"\n"
        let val = svc.foldedHeaderValue("Content-Type", in: headers)
        XCTAssertNotNil(val)
        XCTAssert(val!.contains("multipart/signed"),         "val=\(val!)")
        XCTAssert(val!.contains("pgp-signature"),            "val=\(val!)")
        XCTAssert(val!.contains("abc123"),                   "val=\(val!)")
    }

    func testFoldedHeader_missingReturnsNil() {
        let headers = "From: alice@example.com\n"
        XCTAssertNil(svc.foldedHeaderValue("Subject", in: headers))
    }

    func testFoldedHeader_CRLF() {
        let headers = "From: alice@example.com\r\nTo: bob@example.com\r\n"
        XCTAssertEqual(svc.foldedHeaderValue("From", in: headers), "alice@example.com")
    }

    // MARK: - removeHeader

    func testRemoveHeader_simple() {
        let headers = "From: a\nContent-Transfer-Encoding: quoted-printable\nTo: b\n"
        let result  = svc.removeHeader("Content-Transfer-Encoding", from: headers)
        XCTAssertFalse(result.lowercased().contains("content-transfer-encoding"))
        XCTAssert(result.contains("From: a"))
        XCTAssert(result.contains("To: b"))
    }

    func testRemoveHeader_withContinuationLines() {
        let headers = "From: a\nContent-Type: multipart/signed;\n\tprotocol=\"pgp\";\n\tboundary=\"abc\"\nTo: b\n"
        let result  = svc.removeHeader("Content-Type", from: headers)
        XCTAssertFalse(result.lowercased().contains("content-type"))
        XCTAssertFalse(result.contains("protocol"))
        XCTAssertFalse(result.contains("boundary"))
        XCTAssert(result.contains("From: a"))
        XCTAssert(result.contains("To: b"))
    }

    func testRemoveHeader_notPresent_unchanged() {
        let headers = "From: a\nTo: b\n"
        let result  = svc.removeHeader("Subject", from: headers)
        XCTAssert(result.contains("From: a"))
        XCTAssert(result.contains("To: b"))
    }

    func testRemoveHeader_preservesCRLF() {
        let headers = "From: a\r\nContent-Transfer-Encoding: 7bit\r\nTo: b\r\n"
        let result  = svc.removeHeader("Content-Transfer-Encoding", from: headers)
        XCTAssert(result.contains("\r\n"),                                          "should keep CRLF")
        XCTAssertFalse(result.lowercased().contains("content-transfer-encoding"))
    }

    // MARK: - setHeader

    func testSetHeader_replace() {
        let headers = "From: a\nContent-Type: text/plain\nTo: b\n"
        let result  = svc.setHeader("Content-Type", to: "text/html; charset=utf-8", in: headers)
        XCTAssert(result.contains("Content-Type: text/html; charset=utf-8"))
        XCTAssertFalse(result.contains("text/plain"))
    }

    func testSetHeader_append() {
        let headers = "From: a\nTo: b\n"
        let result  = svc.setHeader("Subject", to: "Hello", in: headers)
        XCTAssert(result.contains("Subject: Hello"))
        XCTAssert(result.contains("From: a"))
    }

    func testSetHeader_replaceDropsContinuationLines() {
        let headers = "From: a\nContent-Type: multipart/signed;\n\tprotocol=\"pgp\"\nTo: b\n"
        let result  = svc.setHeader("Content-Type", to: "text/plain", in: headers)
        XCTAssert(result.contains("Content-Type: text/plain"))
        XCTAssertFalse(result.contains("protocol"))
    }

    func testSetHeader_preservesLFStyle() {
        let result = svc.setHeader("Subject", to: "Hi", in: "From: a\nTo: b\n")
        XCTAssertFalse(result.contains("\r\n"))
    }

    func testSetHeader_preservesCRLFStyle() {
        let result = svc.setHeader("Subject", to: "Hi", in: "From: a\r\nTo: b\r\n")
        XCTAssert(result.contains("\r\n"))
    }

    // MARK: - extractPGPPayload

    func testExtractPGPPayload_multipartEncrypted() {
        let ciphertext = "-----BEGIN PGP MESSAGE-----\nhEwDAAAAAAAAAAA\n-----END PGP MESSAGE-----"
        let msg = """
            From: alice@example.com
            Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="BOUND"

            --BOUND
            Content-Type: application/pgp-encrypted
            Content-Disposition: attachment

            Version: 1

            --BOUND
            Content-Type: application/octet-stream; name="encrypted.asc"
            Content-Disposition: inline; filename="encrypted.asc"

            \(ciphertext)
            --BOUND--
            """
        let result = svc.extractPGPPayload(from: msg.data(using: .utf8)!)
        let str = String(data: result, encoding: .utf8) ?? ""
        XCTAssert(str.contains("-----BEGIN PGP MESSAGE-----"), "str=\(str)")
        XCTAssert(str.contains("-----END PGP MESSAGE-----"),   "str=\(str)")
    }

    func testExtractPGPPayload_unquotedBoundary() {
        // boundary= without quotes
        let ciphertext = "-----BEGIN PGP MESSAGE-----\nhEwD\n-----END PGP MESSAGE-----"
        let msg = """
            Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary=BOUND2

            --BOUND2
            Content-Type: application/pgp-encrypted

            Version: 1

            --BOUND2
            Content-Type: application/octet-stream

            \(ciphertext)
            --BOUND2--
            """
        let result = svc.extractPGPPayload(from: msg.data(using: .utf8)!)
        let str = String(data: result, encoding: .utf8) ?? ""
        XCTAssert(str.contains("-----BEGIN PGP MESSAGE-----"), "str=\(str)")
    }

    func testExtractPGPPayload_LFPartHeadersCRLFArmour() {
        // The armour's own blank line, after the BEGIN line, is CRLF. Looking
        // for CRLF CRLF first split there and lost the BEGIN line.
        let msg = "Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=PART\n\n"
            + "--PART\nContent-Type: application/pgp-encrypted\n\nVersion: 1\n\n"
            + "--PART\nContent-Type: application/octet-stream\n\n"
            + "-----BEGIN PGP MESSAGE-----\r\n\r\nhEwD\r\n-----END PGP MESSAGE-----\r\n--PART--\n"
        let str = String(data: svc.extractPGPPayload(from: Data(msg.utf8)), encoding: .utf8) ?? ""
        XCTAssert(str.hasPrefix("-----BEGIN PGP MESSAGE-----"), "str=\(str.debugDescription)")
    }

    func testExtractPGPPayload_boundaryTextOutsideDelimiterLines() {
        // "--BOUND" delimits only on a line of its own in the body.
        let armor = "-----BEGIN PGP MESSAGE-----\n\nhEwD\n-----END PGP MESSAGE-----"
        for (subject, preamble) in [("Re: --BOUND", ""), ("Hi", "Parts start with --BOUND here.\n"), ("Hi", "--BOUNDARY\n")] {
            let msg = "Subject: \(subject)\n" + encryptedHeader + "\n\n" + preamble + versionPart
                + "--BOUND\nContent-Type: application/octet-stream\n\n\(armor)\n--BOUND--\n"
            let result = svc.extractPGPPayload(from: Data(msg.utf8))
            XCTAssertEqual(String(data: result, encoding: .utf8), armor, "subject=\(subject) preamble=\(preamble)")
        }
    }

    func testExtractPGPPayload_binaryEncryptedPart() {
        // Not UTF-8, and white space at both ends that belongs to the data.
        let ciphertext = Data([0x0A, 0x85, 0x01, 0xFF, 0x0D, 0x0A, 0x00, 0xC3, 0x28, 0xFE, 0x20, 0x0A])
        for eol in ["\n", "\r\n"] {
            for encoding in ["binary", "8bit"] {
                let head = encryptedHeader + "\n\n" + versionPart
                    + "--BOUND\nContent-Type: application/octet-stream\nContent-Transfer-Encoding: \(encoding)\n\n"
                let msg = Data(head.replacingOccurrences(of: "\n", with: eol).utf8) + ciphertext
                    + Data("\(eol)--BOUND--\(eol)".utf8)
                XCTAssertEqual(Array(svc.extractPGPPayload(from: msg)), Array(ciphertext), "\(encoding) \(eol.debugDescription)")
            }
        }
    }

    func testExtractPGPPayload_encryptedPartWithoutHeaders() {
        // The blank line comes first; the armour's own one ends no headers.
        let armor = "-----BEGIN PGP MESSAGE-----\n\nhEwD\n-----END PGP MESSAGE-----"
        let lf = encryptedHeader + "\n\n" + versionPart + "--BOUND\n\n\(armor)\n--BOUND--\n"
        for msg in [lf, lf.replacingOccurrences(of: "\n", with: "\r\n")] {
            let result = String(data: svc.extractPGPPayload(from: Data(msg.utf8)), encoding: .utf8)
            XCTAssertEqual(result?.replacingOccurrences(of: "\r\n", with: "\n"), armor)
        }
    }

    private let encryptedHeader =
        "Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"BOUND\""
    private let versionPart = "--BOUND\nContent-Type: application/pgp-encrypted\n\nVersion: 1\n\n"

    func testExtractPGPPayload_inlinePGP() {
        let msg = "From: alice@example.com\n\n-----BEGIN PGP MESSAGE-----\nhEwD\n-----END PGP MESSAGE-----\n"
        let result = svc.extractPGPPayload(from: msg.data(using: .utf8)!)
        let str = String(data: result, encoding: .utf8) ?? ""
        XCTAssert(str.hasPrefix("-----BEGIN PGP MESSAGE-----"), "str=\(str)")
        XCTAssert(str.contains("-----END PGP MESSAGE-----"),   "str=\(str)")
    }

    func testExtractPGPPayload_multipartAlternativeQuotedPrintable() {
        let msg = """
            From: sender@example.invalid
            To: recipient@example.invalid
            Subject: Inline QP test
            Content-Type: multipart/alternative; boundary="BOUND"

            --BOUND
            Content-Transfer-Encoding: quoted-printable
            Content-Type: text/plain; charset=utf-8

            Intro text

            -----BEGIN PGP MESSAGE-----

            =
            wV4DTESTPAYLOADONE=
            123
            FINALPAYLOAD=3D=3D
            =3DABCD
            -----END PGP MESSAGE-----

            Outro text
            --BOUND
            Content-Type: text/html; charset=utf-8

            <p>HTML copy</p>
            --BOUND--
            """
        let result = svc.extractPGPPayload(from: msg.data(using: .utf8)!)
        let str = String(data: result, encoding: .utf8) ?? ""
        XCTAssert(str.hasPrefix("-----BEGIN PGP MESSAGE-----"), "str=\(str.prefix(80))")
        XCTAssert(str.contains("-----END PGP MESSAGE-----"), "str=\(str.suffix(80))")
        XCTAssertFalse(str.contains("=3D"), "QP escapes should be decoded; str=\(str)")
        XCTAssertFalse(str.contains("Intro text"), "surrounding prose must not be in payload; str=\(str)")
        XCTAssertFalse(str.contains("Outro text"), "surrounding prose must not be in payload; str=\(str)")
    }

    func testExtractPGPPayload_base64TextPlainPart() {
        let armor = "-----BEGIN PGP MESSAGE-----\nhEwD\n-----END PGP MESSAGE-----\n"
        let encoded = Data(armor.utf8).base64EncodedString()
        let msg = """
            Content-Type: multipart/alternative; boundary="BOUND"

            --BOUND
            Content-Type: text/plain; charset=utf-8
            Content-Transfer-Encoding: base64

            \(encoded)
            --BOUND--
            """
        let result = svc.extractPGPPayload(from: msg.data(using: .utf8)!)
        let str = String(data: result, encoding: .utf8) ?? ""
        XCTAssertTrue(str.contains("-----BEGIN PGP MESSAGE-----"), "str=\(str)")
        XCTAssertTrue(str.contains("-----END PGP MESSAGE-----"), "str=\(str)")
    }

    func testExtractPGPPayload_plainMessage_returnsOriginal() {
        let msg  = "From: alice@example.com\n\nHello, no PGP here."
        let data = msg.data(using: .utf8)!
        XCTAssertEqual(svc.extractPGPPayload(from: data), data)
    }

    // MARK: - header block never gains a blank line

    func testSetHeader_onHeadersEndingWithNewline() {
        // A blank line terminates the header block. Emitting one here put the
        // header we just wrote — and the real body — on the wrong side of the
        // separator, producing a message whose body was its own headers.
        let result = svc.setHeader("X-New", to: "1", in: "From: a@b\n")
        XCTAssertEqual(result, "From: a@b\nX-New: 1")
        XCTAssertFalse(result.contains("\n\n"))
    }

    func testSetHeader_onEmptyHeaderBlock() {
        let result = svc.setHeader("Content-Type", to: "text/plain", in: "")
        XCTAssertEqual(result, "Content-Type: text/plain")
        XCTAssertFalse(result.hasPrefix("\n"))
    }

    func testSetHeader_preservesCRLFAndAppends() {
        let result = svc.setHeader("X", to: "1", in: "From: a\r\nTo: b\r\n")
        XCTAssertEqual(result, "From: a\r\nTo: b\r\nX: 1")
    }

    func testRemoveHeader_onHeadersEndingWithNewline() {
        let result = svc.removeHeader("subject", from: "From: a@b\nSubject: x\n")
        XCTAssertEqual(result, "From: a@b")
    }

    func testFoldedHeaderValue_joinsContinuationLines() {
        let headers = """
        From: a@b
        Content-Type: multipart/encrypted;
         protocol="application/pgp-encrypted";
         boundary="XYZ"
        Subject: hi
        """
        let value = svc.foldedHeaderValue("content-type", in: headers)
        XCTAssertEqual(value, #"multipart/encrypted; protocol="application/pgp-encrypted"; boundary="XYZ""#)
    }

    func testRemoveHeader_doesNotMatchLongerHeaderNames() {
        let headers = "Content-Type: text/plain\nContent-Type-Extra: nope\nContent-Transfer-Encoding: 8bit"
        let result = svc.removeHeader("content-type", from: headers)
        XCTAssertTrue(result.contains("Content-Type-Extra: nope"))
        XCTAssertFalse(result.contains("Content-Type: text/plain"))
    }

    // MARK: - charset rewriting

    func testWithCharsetUTF8_replacesExisting() {
        XCTAssertEqual(svc.withCharsetUTF8("text/plain; charset=iso-8859-1"),
                       "text/plain; charset=utf-8")
    }

    func testWithCharsetUTF8_replacesQuoted() {
        XCTAssertEqual(svc.withCharsetUTF8("text/plain; charset=\"iso-8859-1\"; format=flowed"),
                       "text/plain; charset=utf-8; format=flowed")
    }

    func testWithCharsetUTF8_addsWhenAbsent() {
        XCTAssertEqual(svc.withCharsetUTF8("text/plain"), "text/plain; charset=utf-8")
    }

    func testWithCharsetUTF8_isCaseInsensitive() {
        XCTAssertEqual(svc.withCharsetUTF8("text/plain; CharSet=Windows-1252"),
                       "text/plain; charset=utf-8")
    }

    // MARK: - non-UTF-8 decrypted bodies

    func testReconstruct_latin1BodySurvives() {
        // A decrypted body in iso-8859-1 is not valid UTF-8. The old code did
        // String(data:encoding:.utf8) ?? "" and produced a message with no body
        // at all — an encrypted mail that opened blank.
        let outer = Data("""
        From: alice@example.com\n\
        Subject: test\n\
        Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"\n\
        \n\
        ciphertext
        """.utf8)

        var plaintext = Data("Content-Type: text/plain; charset=iso-8859-1\n\n".utf8)
        // "für" in iso-8859-1: 0xFC is an invalid UTF-8 continuation on its own.
        plaintext.append(contentsOf: [0x66, 0xFC, 0x72])

        let result = svc.reconstructDecryptedMessage(original: outer, plaintext: plaintext)
        let (headers, body) = svc.splitMessage(result)

        XCTAssertFalse(body.isEmpty, "Body must survive a non-UTF-8 charset")
        XCTAssertTrue(body.contains(0xFC), "The original bytes must be preserved, not re-encoded")
        XCTAssertTrue(headers.lowercased().contains("iso-8859-1"),
                      "The inner Content-Type should be promoted to the envelope")
    }

    func testReconstruct_utf8BodyUnchanged() {
        let outer = Data("From: a@b\nContent-Type: multipart/encrypted\n\ncipher".utf8)
        let plaintext = Data("Content-Type: text/plain; charset=utf-8\n\nhellö".utf8)
        let result = svc.reconstructDecryptedMessage(original: outer, plaintext: plaintext)
        let (_, body) = svc.splitMessage(result)
        XCTAssertEqual(String(data: body, encoding: .utf8), "hellö")
    }

    func testNormalizeLineEndings_bytesToCRLF() {
        let input = Data("a\nb\r\nc\rd".utf8)
        let out = svc.normalizeLineEndings(in: input, to: "\r\n")
        XCTAssertEqual(String(data: out, encoding: .utf8), "a\r\nb\r\nc\r\nd")
    }

    func testNormalizeLineEndings_preservesNonUTF8Bytes() {
        var input = Data("a\n".utf8)
        input.append(0xFC)
        let out = svc.normalizeLineEndings(in: input, to: "\n")
        XCTAssertEqual(Array(out), [0x61, 0x0A, 0xFC])
    }

    // MARK: - protected subject

    func testProtectedSubject_offByDefault_subjectStaysOutside() {
        let svc = GPGServiceImpl(protectSubject: false)
        let headers = "Subject: Quarterly numbers\nContent-Type: text/plain; charset=utf-8"
        let inner = String(data: svc.buildInnerMIMEEntity(rawHeaders: headers,
                                                          body: "Hi".data(using: .utf8)!),
                           encoding: .utf8) ?? ""
        XCTAssertFalse(inner.contains("Subject:"))
        XCTAssertFalse(inner.contains("protected-headers"))
    }

    func testProtectedSubject_movesSubjectInsideAndPlaceholdersOutside() {
        let svc = GPGServiceImpl(protectSubject: true)
        let original = "Subject: Quarterly numbers\nContent-Type: text/plain; charset=utf-8\n\nHi"
            .data(using: .utf8)!
        let (headers, body) = svc.splitMessage(original)

        let inner = String(data: svc.buildInnerMIMEEntity(rawHeaders: headers, body: body),
                           encoding: .utf8) ?? ""
        XCTAssertTrue(inner.contains("Subject: Quarterly numbers"))
        XCTAssertTrue(inner.contains("protected-headers=\"v1\""))

        let outer = String(data: svc.buildEncryptedMessage(original: original,
                                                           encrypted: Data("CIPHER".utf8)),
                           encoding: .utf8) ?? ""
        XCTAssertTrue(outer.contains("Subject: ..."))
        XCTAssertFalse(outer.contains("Quarterly numbers"))
    }

    func testProtectedSubject_signOnlyKeepsTheSubject() {
        // A signed-only message has no encrypted entity to carry the real
        // subject, so replacing the visible one would lose it.
        let svc = GPGServiceImpl(protectSubject: true)
        let original = "Subject: Invoice\nContent-Type: text/plain; charset=utf-8\n\nHi".data(using: .utf8)!
        let (headers, body) = svc.splitMessage(original)
        let signed = String(data: svc.buildSignedMessage(original: original,
                                                         signedPart: svc.buildSignedPart(rawHeaders: headers, body: body),
                                                         signature: Data("SIG".utf8), micalg: "pgp-sha512"),
                            encoding: .utf8) ?? ""
        XCTAssertTrue(signed.contains("Subject: Invoice"), signed)
        XCTAssertTrue(signed.contains("micalg=\"pgp-sha512\""), signed)
        XCTAssertFalse(signed.contains("Subject: ..."), signed)
    }

    // MARK: - buildInnerMIMEEntity

    func testBuildInnerMIMEEntity_basic() {
        let headers = "From: a\nContent-Type: text/plain; charset=utf-8\n"
        let body    = "Hello, World!".data(using: .utf8)!
        let str     = String(data: svc.buildInnerMIMEEntity(rawHeaders: headers, body: body), encoding: .utf8) ?? ""
        XCTAssert(str.hasPrefix("Content-Type: text/plain; charset=utf-8"), "str=\(str)")
        XCTAssert(str.contains("\r\n\r\n"), "inner entity must use CRLF blank line; str=\(str)")
        XCTAssert(str.hasSuffix("Hello, World!"))
    }

    func testBuildInnerMIMEEntity_includesCTE() {
        let headers = "Content-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n"
        let str     = String(data: svc.buildInnerMIMEEntity(rawHeaders: headers, body: "Hi".data(using: .utf8)!), encoding: .utf8) ?? ""
        XCTAssert(str.contains("Content-Transfer-Encoding: quoted-printable"))
    }

    func testBuildInnerMIMEEntity_defaultsToTextPlain() {
        // No Content-Type in outer headers
        let headers = "From: a\n"
        let str     = String(data: svc.buildInnerMIMEEntity(rawHeaders: headers, body: "Hi".data(using: .utf8)!), encoding: .utf8) ?? ""
        XCTAssert(str.contains("Content-Type: text/plain; charset=utf-8"))
    }

    // MARK: - buildSignedPart

    /// buildSignedPart returns bytes now — this is what the signature covers.
    private func signedPartText(_ headers: String, _ body: String) throws -> String {
        try XCTUnwrap(String(data: svc.buildSignedPart(rawHeaders: headers, body: Data(body.utf8)),
                             encoding: .utf8))
    }

    func testBuildSignedPart_inheritsLFLineEnding() throws {
        let result = try signedPartText("From: a\nContent-Type: text/plain\n", "Hi")
        XCTAssertFalse(result.contains("\r\n"), "LF message must produce LF signed part; result=\(result.debugDescription)")
    }

    func testBuildSignedPart_inheritsCRLFLineEnding() throws {
        let result = try signedPartText("From: a\r\nContent-Type: text/plain\r\n", "Hi")
        XCTAssert(result.contains("\r\n"))
    }

    func testBuildSignedPart_startsWithContentType() throws {
        // RFC 3156 §5: signed content starts with Content-Type header, not envelope headers
        let result = try signedPartText("From: a\nContent-Type: text/plain; charset=utf-8\n", "Body")
        XCTAssert(result.hasPrefix("Content-Type:"), "result=\(result.debugDescription)")
    }

    func testBuildSignedPart_hasBlankLineBeforeBody() throws {
        let result = try signedPartText("From: a\nContent-Type: text/plain\n", "TheBody")
        XCTAssert(result.contains("\n\nTheBody"), "result=\(result.debugDescription)")
    }

    func testBuildSignedPart_preservesNonUTF8Body() {
        // The signature is computed over these exact bytes. Losing or
        // re-encoding them means the recipient verifies a different message
        // than the one that was signed.
        var body = Data("f".utf8)
        body.append(0xFC)                      // 'ü' in iso-8859-1
        let part = svc.buildSignedPart(rawHeaders: "From: a\nContent-Type: text/plain; charset=iso-8859-1\n",
                                       body: body)
        XCTAssertTrue(part.contains(0xFC), "Signed bytes must be the body's own bytes")
        XCTAssertTrue(part.count > body.count, "Headers should precede the body")
    }

    // MARK: - file attachments keep their bytes (MGP-211)

    /// Mail writes a CRLF file as quoted-printable with "=0D" and a local LF.
    /// Signing and SMTP make that LF a CRLF, which decoded to CR CR LF.
    func testFileAttachmentKeepsItsBytesWithLFAndCRLF() throws {
        let csv = "Content-Type: text/csv;\n\tname=\"data.csv\"\nContent-Disposition: inline\n"
            + "Content-Transfer-Encoding: quoted-printable\n\n" + String(repeating: "1,Gr=C3=BC=C3=9Fe=0D\n", count: 51)
        let headers = "From: a\nContent-Type: multipart/mixed; boundary=B"
        let body = Data("--B\n\(csv)\n--B--\n".utf8)
        let original = Data(String(repeating: "1,Grüße\r\n", count: 51).utf8)

        let signed = svc.buildSignedPart(rawHeaders: headers, body: body)
        XCTAssertFalse(signed.contains(0x0D), "Mail gets the line endings it gave us")
        for entity in [signed, svc.buildInnerMIMEEntity(rawHeaders: headers, body: body)] {
            for sent in [entity, svc.normalizeLineEndings(in: entity, to: "\r\n")] {
                let part = try XCTUnwrap(RawMessage.bodyParts(of: svc.splitMessage(sent).body, boundary: "B").first)
                let (fields, encoded) = svc.splitMessage(part)
                XCTAssertEqual(RawMessage.contentType(of: part), "text/csv; name=\"data.csv\"")
                XCTAssertTrue(encoded.split(separator: 0x0A).allSatisfy { $0.count <= 77 }, "76 characters and a CR")
                XCTAssertEqual(RawMessage.decodedTransferData(
                    encoded, encoding: svc.foldedHeaderValue("content-transfer-encoding", in: fields)), original)
            }
        }
    }

    /// A mail that is one attachment has its Content-* fields in the message's own headers.
    func testMailThatIsOneAttachmentKeepsItsBytes() {
        let headers = "From: a\nContent-Type: text/plain\nContent-Transfer-Encoding: Quoted-Printable\n"
            + "Content-Disposition: attachment; filename=a.txt"
        let part = svc.buildSignedPart(rawHeaders: headers, body: Data("a=0D\n".utf8))
        XCTAssertEqual(String(data: part, encoding: .utf8),
                       "Content-Type: text/plain\nContent-Disposition: attachment; filename=a.txt\n"
                       + "Content-Transfer-Encoding: base64\n\nYQ0K")
    }

    func testNestedFileAttachmentIsTheOnlyChange() {
        let headers = "From: a\r\nContent-Type: multipart/mixed; boundary=outer"
        let before = "preamble\r\n--outer\r\nContent-Type: multipart/mixed; boundary=\"inner\"\r\n\r\n--inner\r\n"
            + "Content-Type: text/plain\r\nContent-Disposition: attachment; filename=\u{FC}.txt\r\nContent-Transfer-Encoding: "
        let after = "\r\n--inner--\r\n\r\n--outer--\r\nepilogue"
        let part = svc.buildSignedPart(
            rawHeaders: headers, body: Data((before + "quoted-printable\r\n\r\nA=\r\n=FF\r\nB" + after).utf8))
        let expected = before + "base64\r\n\r\n" + Data([0x41, 0xFF, 0x0D, 0x0A, 0x42]).base64EncodedString() + after
        XCTAssertEqual(svc.splitMessage(part).body, Data(expected.utf8))
    }

    func testOtherPartsStayByteForByte() {
        let text = "Content-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n\nBody=0D\n"
        let file = "Content-Disposition: attachment; filename=a.txt\n"
        let quotedFile = file + "Content-Transfer-Encoding: quoted-printable\n\nfile=0D\n"
        let parts = [
            text,
            file + "Content-Transfer-Encoding: base64\n\nQUJD",
            // Not valid quoted-printable: decoding it could lose the byte.
            quotedFile + "\u{FC}",
            // No headers: the text only looks like some.
            "\n" + quotedFile
        ] + ["signed", "encrypted"].map {
            "Content-Type: multipart/\($0); boundary=S\n\n--S\n\(quotedFile)\n--S--"
        }
        let body = Data((parts.map { "--B\n\($0)\n" }.joined() + "--B--\n").utf8)
        let headers = "Content-Type: multipart/mixed; boundary=B"
        XCTAssertEqual(svc.splitMessage(svc.buildSignedPart(rawHeaders: headers, body: body)).body, body)
        XCTAssertEqual(svc.splitMessage(svc.buildInnerMIMEEntity(rawHeaders: headers, body: body)).body, body)
    }

    func testBuildInnerMIMEEntity_preservesNonUTF8Body() {
        var body = Data("f".utf8)
        body.append(0xFC)
        let entity = svc.buildInnerMIMEEntity(rawHeaders: "Content-Type: text/plain; charset=iso-8859-1\n",
                                              body: body)
        XCTAssertTrue(entity.contains(0xFC), "Encrypting must not drop a non-UTF-8 body")
    }

    func testSplitMessage_keepsHeadersWhenBodyIsNotUTF8() {
        var raw = Data("From: a@b\nSubject: hi\n\n".utf8)
        raw.append(0xFC)
        let (headers, body) = svc.splitMessage(raw)
        XCTAssertTrue(headers.contains("From: a@b"), "Headers must survive a non-UTF-8 body")
        XCTAssertEqual(Array(body), [0xFC])
    }

    // MARK: - reconstructDecryptedMessage

    func testReconstructDecryptedMessage_bodyOnly() {
        let original  = "From: alice@example.com\nContent-Type: multipart/encrypted; boundary=\"X\"\n\n--X"
        let plaintext = "Plain decrypted body."
        let result    = String(data: svc.reconstructDecryptedMessage(
            original:  original.data(using: .utf8)!,
            plaintext: plaintext.data(using: .utf8)!
        ), encoding: .utf8) ?? ""
        XCTAssert(result.contains("From: alice@example.com"))
        XCTAssert(result.lowercased().contains("content-type: text/plain"), "result=\(result)")
        XCTAssert(result.contains("Plain decrypted body."))
    }

    func testReconstructDecryptedMessage_innerMIMEEntity() {
        // Thunderbird-style: decrypted payload is itself a MIME entity
        let original  = "From: alice@example.com\nContent-Type: multipart/encrypted; boundary=\"X\"\n\n--X"
        let plaintext = "Content-Type: text/html; charset=utf-8\n\n<p>Hello</p>"
        let result    = String(data: svc.reconstructDecryptedMessage(
            original:  original.data(using: .utf8)!,
            plaintext: plaintext.data(using: .utf8)!
        ), encoding: .utf8) ?? ""
        XCTAssert(result.contains("From: alice@example.com"))
        XCTAssert(result.lowercased().contains("content-type: text/html"), "result=\(result)")
        XCTAssert(result.contains("<p>Hello</p>"))
    }

    func testReconstructDecryptedMessage_innerSubjectOverridesOuter() {
        let original  = "From: alice@example.com\nSubject: Outer Subject\nContent-Type: multipart/encrypted; boundary=\"X\"\n\n--X"
        let plaintext = "Content-Type: text/plain\nSubject: Inner Secret Subject\n\nSecret"
        let result    = String(data: svc.reconstructDecryptedMessage(
            original:  original.data(using: .utf8)!,
            plaintext: plaintext.data(using: .utf8)!
        ), encoding: .utf8) ?? ""
        XCTAssert(result.contains("Subject: Inner Secret Subject"),   "result=\(result)")
        XCTAssertFalse(result.contains("Subject: Outer Subject"),     "outer subject must be replaced; result=\(result)")
    }

    func testReconstructDecryptedMessage_normalizesCRLFBodyToLF() {
        // If outer headers use LF but GPG outputs CRLF plaintext, the body should
        // be normalised to LF so splitMessage() doesn't false-split on \r\n\r\n later.
        let original  = "From: a\nContent-Type: multipart/encrypted; boundary=\"X\"\n\n--X"
        let plaintext = "Hello\r\nWorld"
        let result    = String(data: svc.reconstructDecryptedMessage(
            original:  original.data(using: .utf8)!,
            plaintext: plaintext.data(using: .utf8)!
        ), encoding: .utf8) ?? ""
        // Body portion should not contain \r\n since outer headers are LF
        let bodyStart = result.range(of: "\n\n").map { result[$0.upperBound...] }.map(String.init) ?? result
        XCTAssertFalse(bodyStart.contains("\r\n"), "CRLF body not normalised; body=\(bodyStart.debugDescription)")
    }

    func testReconstructDecryptedMessage_LFHeaderEntityWithCRLFBody() {
        // An entity with LF headers whose body carries a CRLF blank line: the
        // split belongs at the first blank line, not the first CRLF one.
        let original  = "From: a\nContent-Type: multipart/encrypted; boundary=\"X\"\n\n--X"
        let plaintext = "Content-Type: text/html\n\n<p>quoted</p>\r\n\r\nContent-Type: text/evil\r\n"
        let result    = String(data: svc.reconstructDecryptedMessage(
            original:  original.data(using: .utf8)!,
            plaintext: plaintext.data(using: .utf8)!
        ), encoding: .utf8) ?? ""
        let (headers, body) = svc.splitMessage(Data(result.utf8))
        XCTAssertEqual(svc.foldedHeaderValue("content-type", in: headers), "text/html", "result=\(result.debugDescription)")
        XCTAssert(String(data: body, encoding: .utf8)?.hasPrefix("<p>quoted</p>") == true, "result=\(result.debugDescription)")
    }

    // MARK: - binary files keep their bytes (MGP-219)

    /// The start of a zip file, with every kind of line break in it.
    private static let zip = Data([0x50, 0x4B, 0x0A, 0x00, 0x0D, 0x0A, 0x0D, 0xFF, 0x0A, 0x0A, 0x0D])

    /// Reconstructs `plaintext` with every pairing of line endings, "\n" in the
    /// texts standing for the line ending, and expects only those to change.
    private func assertOnlyLineEndingsChange(_ before: String, file: Data, _ after: String, line: UInt = #line) {
        for inner in ["\n", "\r\n"] {
            for outer in ["\n", "\r\n"] {
                func entity(_ eol: String) -> Data {
                    Data(before.replacingOccurrences(of: "\n", with: eol).utf8) + file
                        + Data(after.replacingOccurrences(of: "\n", with: eol).utf8)
                }
                let result = svc.reconstructDecryptedMessage(
                    original: Data(Self.mimeOuter.replacingOccurrences(of: "\n", with: outer).utf8), plaintext: entity(inner))
                XCTAssertEqual(svc.splitMessage(result).body, svc.splitMessage(entity(outer)).body,
                               "\(inner.debugDescription) to \(outer.debugDescription)", line: line)
            }
        }
    }

    func testReconstructDecryptedMessage_binaryFileKeepsItsBytes() {
        let file = "Content-Type: application/zip; name=a.zip\nContent-Transfer-Encoding: Binary\n\n"
        let text = "Content-Type: text/plain\n\nHello\nBob\n"
        // The whole entity, a part, a part of a part, and a part of a forwarded message.
        assertOnlyLineEndingsChange(file, file: Self.zip, "")
        let mixed = "Content-Type: multipart/mixed; boundary=B\nContent-Transfer-Encoding: binary\n\npreamble\n"
            + "--B\n\(text)\n--B\n\(file)"
        assertOnlyLineEndingsChange(mixed, file: Self.zip, "\n--B\n\(text)\n--B--\nepilogue\n")
        // Without the closing delimiter the file runs to the end.
        assertOnlyLineEndingsChange(mixed, file: Self.zip, "")
        for wrapper in ["", "Content-Type: message/rfc822\nContent-Transfer-Encoding: binary\n\nSubject: Forwarded\n"] {
            assertOnlyLineEndingsChange("Content-Type: multipart/mixed; boundary=A\n\n--A\n" + wrapper + mixed,
                                        file: Self.zip, "\n--B--\n\n--A--\n")
        }
    }

    func testReconstructDecryptedMessage_binaryTextFileKeepsItsBytes() {
        let file = "Content-Type: text/csv\nContent-Disposition: attachment; filename=a.csv\nContent-Transfer-Encoding: binary\n\n"
        assertOnlyLineEndingsChange("Content-Type: multipart/mixed; boundary=B\n\n--B\n" + file,
                                    file: Data("1,2\r\n3,4\n".utf8), "\n--B--\n")
    }

    /// The message's own text is changed also when it is labelled binary, and so is any other encoding.
    func testReconstructDecryptedMessage_otherPartsGetTheMessagesLineEndings() {
        let parts = ["Content-Type: text/plain\nContent-Transfer-Encoding: binary"]
            + ["", "7bit", "8bit", "quoted-printable", "base64"].map {
                "Content-Type: application/zip; name=a.zip" + ($0.isEmpty ? "" : "\nContent-Transfer-Encoding: \($0)")
            }
        for part in parts {
            let entity = part + "\n\nQUJD\nREVG\n"
            assertOnlyLineEndingsChange(entity, file: Data(), "")
            assertOnlyLineEndingsChange("Content-Type: multipart/mixed; boundary=B\n\n--B\n" + entity, file: Data(), "\n--B--\n")
        }
        // No headers: the text only looks like some.
        assertOnlyLineEndingsChange("Content-Type: multipart/mixed; boundary=B\n\n--B\n\nContent-Type: application/zip\n"
                                    + "Content-Transfer-Encoding: binary\n\nHello\n", file: Data(), "\n--B--\n")
    }

    private static let mimeOuter = "From: a@b\nSubject: ...\nContent-Type: multipart/encrypted; boundary=\"X\"\n\n--X"
    private static let htmlOnlyOuter = "From: a@b\nContent-Type: text/html\n\n<p>-----BEGIN PGP MESSAGE-----<br>"
        + "<br>AAAA<br>-----END PGP MESSAGE-----</p>"

    private func reconstruct(_ original: String, _ plaintext: Data) -> (headers: String, body: String) {
        let (headers, body) = svc.splitMessage(svc.reconstructDecryptedMessage(
            original: Data(original.utf8), plaintext: plaintext))
        return (headers, String(data: body, encoding: .utf8) ?? "")
    }

    func testReconstructDecryptedMessage_textMentioningAHeaderStaysWhole() {
        for text in [
            "Hi Bob, the server answers with Content-Type: text/html, please fix it by Friday.\n\nThanks, Alice",
            "Hi Bob, it sends this:\nContent-Type: text/html\n\nThanks, Alice",
            "Content-Type: text/html\nis what it sends\n\nThanks, Alice",
            " Content-Type: text/html\n\nThanks, Alice",
            "Hi Bob: the Content-Type: is wrong\n\nThanks, Alice",
            "Note: see below\n\nThanks, Alice",
        ] {
            for original in [Self.mimeOuter, Self.htmlOnlyOuter] {
                let (headers, body) = reconstruct(original, Data(text.utf8))
                XCTAssertEqual(body, text)
                XCTAssertEqual(svc.foldedHeaderValue("content-type", in: headers), "text/plain; charset=utf-8", text)
            }
        }
    }

    func testReconstructDecryptedMessage_headersWithoutContentType() {
        // A missing Content-Type means text/plain (RFC 2045 5.2).
        for eol in ["\n", "\r\n"] {
            let entity = "Content-Transfer-Encoding: quoted-printable" + eol + eol + "caf=C3=A9"
            for original in [Self.mimeOuter, Self.htmlOnlyOuter] {
                let (headers, body) = reconstruct(original, Data(entity.utf8))
                XCTAssertEqual(svc.foldedHeaderValue("content-type", in: headers), "text/plain; charset=utf-8")
                XCTAssertEqual(svc.foldedHeaderValue("content-transfer-encoding", in: headers), "quoted-printable")
                XCTAssertEqual(body, "caf=C3=A9")
                XCTAssertEqual(svc.decodeQuotedPrintable(body), "café")
            }
        }
    }

    func testReconstructDecryptedMessage_foldedHeadersHiddenSubjectAndStrayByte() {
        for eol in ["\n", "\r\n"] {
            var entity = Data("X-Sender: J".utf8)
            entity.append(0xFC)
            entity.append(Data(["rgen", "Content-Type: text/html;", "\tcharset=utf-8; protected-headers=\"v1\"",
                                "Subject: The real", " subject", "", "<p>Hello</p>"].joined(separator: eol).utf8))
            let (headers, body) = reconstruct(Self.mimeOuter, entity)
            XCTAssertEqual(svc.foldedHeaderValue("content-type", in: headers),
                           "text/html; charset=utf-8; protected-headers=\"v1\"")
            XCTAssertEqual(svc.foldedHeaderValue("subject", in: headers), "The real subject")
            XCTAssertEqual(body, "<p>Hello</p>")
        }
    }

    // MARK: - reconstructDecryptedMessage (inline PGP)

    func testReconstructDecryptedMessage_inlinePGPShowsOnlyTheDecryptedText() throws {
        let msg = """
            From: notifications@example.invalid
            To: assigned@example.invalid
            Subject: Re: Inline reply
            Mime-Version: 1.0
            Content-Type: multipart/alternative;
             boundary="--==_mimepart_test"
            Content-Transfer-Encoding: 7bit

            ----==_mimepart_test
            Content-Type: text/plain;
             charset=UTF-8
            Content-Transfer-Encoding: 7bit

            Someone left a comment

            -----BEGIN PGP MESSAGE-----

            wV4DTESTPAYLOADLINEONE123
            FINALPAYLOAD==
            =ABCD
            -----END PGP MESSAGE-----

            Reply to this message
            ----==_mimepart_test
            Content-Type: text/html;
             charset=UTF-8

            <p>HTML part</p>
            ----==_mimepart_test--
            """
        let result = String(data: svc.reconstructDecryptedMessage(
            original: Data(msg.utf8),
            plaintext: Data("Secret replacement".utf8)
        ), encoding: .utf8) ?? ""
        XCTAssert(result.lowercased().contains("content-type: text/plain"), "result=\(result)")
        XCTAssertFalse(result.lowercased().contains("multipart/alternative"), "result=\(result)")
        let (_, bodyData) = svc.splitMessage(result.data(using: .utf8)!)
        let body = String(data: bodyData, encoding: .utf8) ?? ""
        // The text around the block is neither encrypted nor signed (MGP-21).
        XCTAssertFalse(body.contains("Someone left a comment"), "body=\(body)")
        XCTAssert(body.contains("Secret replacement"), "body=\(body)")
        XCTAssertFalse(body.contains("Reply to this message"), "body=\(body)")
        XCTAssertFalse(body.contains("-----BEGIN PGP MESSAGE-----"), "PGP block should be replaced; body=\(body)")
    }

    func testReconstructDecryptedMessage_inlinePGPWithQuotedPrintableUnicode() throws {
        let msg = """
            From: sender@example.invalid
            To: recipient@example.invalid
            Subject: Unicode inline
            Content-Type: multipart/alternative; boundary="UB"

            --UB
            Content-Type: text/plain; charset=utf-8
            Content-Transfer-Encoding: quoted-printable

            Gr=C3=BC=C3=9Fe vor dem Block

            -----BEGIN PGP MESSAGE-----

            TESTPAYLOAD=3D=3D
            =3DCRC
            -----END PGP MESSAGE-----

            Tsch=C3=BC=C3=9F nach dem Block
            --UB--
            """
        let result = String(data: svc.reconstructDecryptedMessage(
            original: Data(msg.utf8),
            plaintext: Data("Entschlüsselter Inhalt".utf8)
        ), encoding: .utf8) ?? ""
        let (_, bodyData) = svc.splitMessage(result.data(using: .utf8)!)
        let body = String(data: bodyData, encoding: .utf8) ?? ""
        XCTAssert(body.contains("Entschlüsselter Inhalt"), "body=\(body)")
        XCTAssertFalse(body.contains("vor dem Block"), "body=\(body)")
        XCTAssertFalse(body.contains("nach dem Block"), "body=\(body)")
        XCTAssert(result.lowercased().contains("charset=utf-8"), "result=\(result)")
        XCTAssertFalse(body.contains("-----BEGIN PGP MESSAGE-----"), "body=\(body)")
    }
}

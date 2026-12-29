// IncomingMessageTests.swift
// MailGPGTests

import XCTest
@testable import MailGPG

/// Pins the sender check and the header parsing behind it (MGP-66).
final class IncomingMessageTests: XCTestCase {

    // MARK: - Bare address

    func testBareAddressStripsDisplayName() {
        XCTAssertEqual(IncomingMessage.bareAddress("Marcel Haupt <marcel.haupt@proton.me>"), "marcel.haupt@proton.me")
    }

    func testBareAddressOfBareAddress() {
        XCTAssertEqual(IncomingMessage.bareAddress("  ravi@example.com "), "ravi@example.com")
    }

    func testBareAddressLowercases() {
        XCTAssertEqual(IncomingMessage.bareAddress("Ravi <Ravi@Example.COM>"), "ravi@example.com")
    }

    /// Mail may hand over a display name without the quotes it needs (MGP-158).
    func testBareAddressOfAnUnquotedName() {
        for value in ["Doe, John <x@example.com>", #"5" disk <x@example.com>"#, "sad :( <x@example.com>",
                      #""a<b" 5" :( <x@example.com>"#, "a<b <x@example.com>"] {
            XCTAssertEqual(IncomingMessage.bareAddress(value), "x@example.com", value)
        }
    }

    func testBareAddressKeepsAQuotedLocalPart() {
        XCTAssertEqual(IncomingMessage.bareAddress(#""a \"b"@example.com"#), #""a \"b"@example.com"#)
        XCTAssertEqual(IncomingMessage.bareAddress(#"X <"a b"@example.com>"#), #""a b"@example.com"#)
    }

    func testBareAddressIgnoresAComment() {
        XCTAssertEqual(IncomingMessage.bareAddress("x@example.com (Eve <eve@example.com>)"), "x@example.com")
    }

    /// A From with two mailboxes names no single sender (MGP-67).
    func testFromAddressOfAListIsEmpty() {
        XCTAssertEqual(IncomingMessage.fromAddress(inHeaderValue: "a@example.com, Bob <b@example.com>"), "")
    }

    /// Outlook-style "Last, First" display names: the comma sits inside the quotes (MGP-67).
    func testFromAddressKeepsAQuotedComma() {
        XCTAssertEqual(IncomingMessage.fromAddress(inHeaderValue: #""Doe, John" <John@Example.com>"#), "john@example.com")
    }

    func testFromAddressKeepsAnEscapedQuoteInAQuotedName() {
        XCTAssertEqual(IncomingMessage.fromAddress(inHeaderValue: #""Doe \"JD\", John" <john@example.com>"#),
                       "john@example.com")
    }

    func testFromAddressIgnoresAnglesInAQuotedName() {
        XCTAssertEqual(IncomingMessage.fromAddress(inHeaderValue: #""Eve <alice@example.com>" <eve@example.com>"#),
                       "eve@example.com")
    }

    func testFromAddressKeepsACommaInAComment() {
        XCTAssertEqual(IncomingMessage.fromAddress(inHeaderValue: "john@example.com (Doe, John)"), "john@example.com")
    }

    func testFromAddressKeepsAnEncodedWordWithAComma() {
        XCTAssertEqual(IncomingMessage.fromAddress(inHeaderValue: "=?UTF-8?Q?Doe=2C_John?= <john@example.com>"),
                       "john@example.com")
    }

    // MARK: - RFC 2047

    func testDecodeMIMEWordsQ() {
        XCTAssertEqual(IncomingMessage.decodeMIMEWords("=?UTF-8?Q?verschl=C3=BCsselter_Betreff?="), "verschlüsselter Betreff")
    }

    func testDecodeMIMEWordsB() {
        XCTAssertEqual(IncomingMessage.decodeMIMEWords("=?UTF-8?B?w5xsaQ==?= <ueli@example.com>"), "Üli <ueli@example.com>")
    }

    /// White space between two encoded words is not part of the text (RFC 2047 6.2).
    func testDecodeMIMEWordsJoinsAdjacentWords() {
        XCTAssertEqual(IncomingMessage.decodeMIMEWords("Re: =?UTF-8?Q?B=C3=BC?= =?UTF-8?Q?ro?= =?UTF-8?B?IQ==?= now"),
                       "Re: Büro! now")
    }

    func testDecodeMIMEWordsShowsUndecodableBytesAsReplacementCharacters() {
        XCTAssertEqual(IncomingMessage.decodeMIMEWords("=?UTF-8?Q?B=FCro?="), "B\u{FFFD}ro")
    }

    /// Some senders split a character across two words, though RFC 2047 5 forbids it.
    func testDecodeMIMEWordsJoinsACharacterSplitAcrossWords() {
        for value in ["=?UTF-8?B?w7zD?= =?UTF-8?B?vA==?=",
                      "=?UTF-8?Q?=C3=BC=C3?= =?UTF-8?Q?=BC?=",
                      "=?UTF-8?B?w7zD?=\r\n =?utf-8?Q?=BC?=",
                      "=?UTF-8?Q?=C3=BC=C3?= =?UTF-8*de?B?vA==?="] {
            XCTAssertEqual(IncomingMessage.decodeMIMEWords(value), "üü", value)
        }
        XCTAssertEqual(IncomingMessage.decodeMIMEWords("a =?UTF-8?Q?=F0=9F?= =?UTF-8?Q?=94?= =?UTF-8?Q?=92_x?= b"),
                       "a 🔒 x b")
    }

    func testDecodeMIMEWordsDecodesEachCharsetInItsOwn() {
        XCTAssertEqual(IncomingMessage.decodeMIMEWords("=?UTF-8?Q?=C3=BC?= =?ISO-8859-1?Q?=FC?= =?UTF-8?B?w7w=?="), "üüü")
        XCTAssertEqual(IncomingMessage.decodeMIMEWords("=?UTF-8?Q?=C3?= =?ISO-8859-1?Q?=BC?="), "\u{FFFD}¼")
    }

    func testDecodeMIMEWordsDoesNotJoinWordsAroundOrdinaryText() {
        XCTAssertEqual(IncomingMessage.decodeMIMEWords("=?UTF-8?Q?=C3?= - =?UTF-8?Q?=BC?="), "\u{FFFD} - \u{FFFD}")
    }

    /// One bad word must not cost its neighbours their charset.
    func testDecodeMIMEWordsKeepsGoodWordsBesideABadOne() {
        XCTAssertEqual(IncomingMessage.decodeMIMEWords("=?Shift_JIS?B?k/o=?= =?Shift_JIS?Q?=FF?="), "日\u{FFFD}")
    }

    func testDecodeMIMEWordsLeavesPlainTextAlone() {
        XCTAssertEqual(IncomingMessage.decodeMIMEWords("Plain subject"), "Plain subject")
    }

    // MARK: - Sender check

    private let alice = Signer(email: "alice@example.com",
                               fingerprint: "AABBCCDD112233441122334411223344AABBCCDD", trustLevel: .full,
                               emails: ["alice@example.com", "alice@work.example"],
                               addressValidity: ["alice@example.com": .full, "alice@work.example": .marginal])

    private func message(from headers: [String]) -> Data {
        Data((headers.map { "From: \($0)" } + ["Subject: test", "", "body"]).joined(separator: "\r\n").utf8)
    }

    private func check(_ status: SecurityStatus, from headers: [String]) -> SecurityStatus {
        IncomingMessage.checkSignerMatchesSender(status, messageData: message(from: headers))
    }

    private func assertInvalid(_ status: SecurityStatus, file: StaticString = #filePath, line: UInt = #line) {
        guard case .signatureInvalid = status else {
            return XCTFail("expected signatureInvalid, got \(status)", file: file, line: line)
        }
    }

    func testSenderWithDisplayNameMatches() {
        XCTAssertEqual(check(.signed(signers: [alice]), from: ["Alice <alice@example.com>"]),
                       .signed(signers: [alice.vouching(for: "alice@example.com")]))
    }

    func testBareSenderMatches() {
        XCTAssertEqual(check(.signed(signers: [alice]), from: ["alice@example.com"]),
                       .signed(signers: [alice.vouching(for: "alice@example.com")]))
    }

    func testUppercaseSenderMatches() {
        XCTAssertEqual(check(.signed(signers: [alice]), from: ["Alice <ALICE@Example.com>"]),
                       .signed(signers: [alice.vouching(for: "alice@example.com")]))
    }

    func testBEncodedDisplayNameMatches() {
        XCTAssertEqual(check(.signed(signers: [alice]), from: ["=?UTF-8?B?w4FsaWNl?= <alice@example.com>"]),
                       .signed(signers: [alice.vouching(for: "alice@example.com")]))
    }

    func testQEncodedDisplayNameMatches() {
        XCTAssertEqual(check(.signed(signers: [alice]), from: ["=?UTF-8?Q?=C3=81lice_M=C3=BCller?= <alice@example.com>"]),
                       .signed(signers: [alice.vouching(for: "alice@example.com")]))
    }

    /// The trust shown is the secondary user ID's, not the key's.
    func testSecondaryUserIDMatches() {
        let status = check(.signed(signers: [alice]), from: ["Alice <alice@work.example>"])
        XCTAssertEqual(status, .signed(signers: [alice.vouching(for: "alice@work.example")]))
        guard case .signed(let signers) = status else { return XCTFail("expected signed") }
        XCTAssertEqual(signers.first?.trustLevel, .marginal)
    }

    func testEncryptedStatusStaysEncrypted() {
        XCTAssertEqual(check(.encrypted(signers: [alice]), from: ["Alice <alice@example.com>"]),
                       .encrypted(signers: [alice.vouching(for: "alice@example.com")]))
    }

    func testSignerMismatchIsInvalid() {
        XCTAssertEqual(check(.signed(signers: [alice]), from: ["Bank <service@bank.example>"]),
                       .signatureInvalid(reason: "Signed by alice@example.com, but this message claims to be from "
                                         + "service@bank.example. The signature does not authenticate the sender."))
    }

    func testNoFromIsInvalid() {
        assertInvalid(check(.signed(signers: [alice]), from: []))
    }

    func testTwoFromHeadersAreInvalid() {
        assertInvalid(check(.signed(signers: [alice]), from: ["alice@example.com", "alice@example.com"]))
    }

    func testQuotedCommaInDisplayNameMatches() {
        XCTAssertEqual(check(.signed(signers: [alice]), from: [#""Smith, Alice" <alice@example.com>"#]),
                       .signed(signers: [alice.vouching(for: "alice@example.com")]))
    }

    func testEncodedCommaInDisplayNameMatches() {
        XCTAssertEqual(check(.signed(signers: [alice]), from: ["=?UTF-8?Q?Smith=2C_Alice?= <alice@example.com>"]),
                       .signed(signers: [alice.vouching(for: "alice@example.com")]))
    }

    func testTwoMailboxesInOneFromAreInvalid() {
        assertInvalid(check(.signed(signers: [alice]), from: ["alice@example.com, bob@example.com"]))
    }

    func testUnsignedStatusPassesUnchecked() {
        XCTAssertEqual(check(.encrypted(signers: []), from: []), .encrypted(signers: []))
        XCTAssertEqual(check(.plain, from: []), .plain)
    }

    // MARK: - What Mail is given to display

    private static let signedEntity = "Content-Type: text/plain; charset=utf-8\r\n\r\nHello"

    private static let signedMail = "From: alice@example.com\r\nSubject: Hi\r\nMIME-Version: 1.0\r\n"
        + "Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=\"b1\"\r\n\r\n"
        + "--b1\r\n\(signedEntity)\r\n--b1\r\n"
        + "Content-Type: application/pgp-signature; name=\"signature.asc\"\r\n\r\n"
        + "-----BEGIN PGP SIGNATURE-----\r\niQ==\r\n-----END PGP SIGNATURE-----\r\n--b1--\r\n"

    private func displayed(_ status: SecurityStatus, wasEncrypted: Bool = false) throws -> String {
        let message = Data(Self.signedMail.utf8)
        let signed = try XCTUnwrap(RawMessage.signedParts(of: message)).signed
        let data = IncomingMessage.displayedMessage(message, signedEntity: signed, status: status,
                                                    wasEncrypted: wasEncrypted)
        return try XCTUnwrap(String(data: data, encoding: .utf8))
    }

    /// Mail counts the signature part as an attachment. Saving it while it
    /// stores the flags of a message with signers deadlocks Mail (MGP-70).
    func testDisplayedMessage_reportedAsSignedOrEncryptedHasNoSignaturePart() throws {
        let expected = "From: alice@example.com\r\nSubject: Hi\r\nMIME-Version: 1.0\r\n" + Self.signedEntity
        XCTAssertEqual(try displayed(.signed(signers: [alice])), expected)
        XCTAssertEqual(try displayed(.encrypted(signers: [alice]), wasEncrypted: true), expected)
        XCTAssertEqual(try displayed(.signatureInvalid(reason: "bad"), wasEncrypted: true), expected)
    }

    /// Mail hands over its stored form, with LF, and shows a decoded message
    /// with CRLF as one without content (MGP-81, seen in macOS 27).
    func testMessagesMadeForMail_keepItsLineEndings() throws {
        let stored = Data(Self.signedMail.replacingOccurrences(of: "\r\n", with: "\n").utf8)
        let signed = try XCTUnwrap(RawMessage.signedParts(of: stored)).signed
        let shown = IncomingMessage.displayedMessage(stored, signedEntity: signed, status: .signed(signers: [alice]),
                                                     wasEncrypted: false)
        XCTAssertFalse(shown.contains(0x0D), "the text of a verified signed mail")
        XCTAssertTrue(shown.suffix(7) == Data("\n\nHello".utf8))
        XCTAssertFalse(IncomingMessage.undecryptedMessage(stored, reason: "No key.").contains(0x0D))
    }

    func testDisplayedMessage_withoutAVerdictMailActsOnStaysWhole() throws {
        XCTAssertEqual(try displayed(.signatureInvalid(reason: "bad")), Self.signedMail)
        XCTAssertEqual(try displayed(.keyNotFound(keyID: "AAAAAAAA")), Self.signedMail)
    }

    // MARK: - Mail that could not be decrypted

    private static let armor = "-----BEGIN PGP MESSAGE-----\r\n\r\nhQEMA1234\r\n=abcd\r\n-----END PGP MESSAGE-----"

    func testUndecryptedMessage_keepsTheHeadersAndDropsTheCiphertext() throws {
        let mail = "From: alice@example.com\r\nSubject: Hi\r\nMIME-Version: 1.0\r\n"
            + "Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"b1\"\r\n\r\n"
            + "--b1\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n"
            + "--b1\r\nContent-Type: application/octet-stream\r\n\r\n\(Self.armor)\r\n--b1--\r\n"
        let shown = IncomingMessage.undecryptedMessage(Data(mail.utf8), reason: "The prompt was cancelled.")
        let text = try XCTUnwrap(String(data: shown, encoding: .utf8))

        XCTAssertTrue(text.hasPrefix("From: alice@example.com\r\nSubject: Hi\r\nMIME-Version: 1.0\r\n"), text)
        XCTAssertEqual(RawMessage.contentType(of: shown), "text/plain; charset=utf-8")
        XCTAssertTrue(text.contains("could not decrypt this message"), text)
        XCTAssertTrue(text.contains("The prompt was cancelled."), text)
        XCTAssertFalse(text.contains("PGP MESSAGE"), "the ciphertext made Mail's indexer loop")
        XCTAssertFalse(RawMessage.pgpContent(of: shown).isEncrypted)
    }

    /// The explanation takes the whole message's place, so it must not hide
    /// text or attachments the reader could see without decrypting.
    func testHoldsOnlyCiphertext() {
        let only = RawMessage.holdsOnlyCiphertext
        let header = "From: a@example.com\r\n"
        XCTAssertTrue(only(Data("\(header)\r\n\(Self.armor)\r\n".utf8)))
        XCTAssertTrue(only(Data("\(header)Content-Transfer-Encoding: base64\r\n\r\n"
            .utf8) + Data(Self.armor.utf8).base64EncodedData()))

        let html = header + "Content-Type: text/html\r\n"
        let block = "<div>" + Self.armor.replacingOccurrences(of: "\r\n", with: "<br>\r\n") + "</div>"
        XCTAssertTrue(only(Data("\(html)\r\n\(block)".utf8)))
        XCTAssertTrue(only(Data("\(html)Content-Transfer-Encoding: base64\r\n\r\n".utf8)
            + Data(block.utf8).base64EncodedData()))
        XCTAssertFalse(only(Data("\(html)\r\n<p>See below:</p>\(block)".utf8)))
        XCTAssertFalse(only(Data("\(html)\r\n\(block)<p>Regards</p>".utf8)))

        XCTAssertFalse(only(Data("\(header)\r\nSee below:\r\n\(Self.armor)\r\n".utf8)))
        XCTAssertFalse(only(Data("\(header)\r\n\(Self.armor)\r\nRegards\r\n".utf8)))
        XCTAssertFalse(only(Data("\(header)\r\n\(Self.armor)\r\nand\r\n\(Self.armor)\r\n".utf8)))
        XCTAssertFalse(only(Data(("\(header)Content-Type: multipart/mixed; boundary=\"m\"\r\n\r\n"
            + "--m\r\n\r\n\(Self.armor)\r\n--m\r\nContent-Type: image/png\r\n\r\nx\r\n--m--\r\n").utf8)))
    }

    func testHoldsOnlyCiphertext_multipart() {
        let multipart = { (type: String, parts: [String]) in
            "Content-Type: multipart/\(type); boundary=\"\(type)\"\r\n\r\n"
                + parts.map { "--\(type)\r\n\($0)\r\n" }.joined() + "--\(type)--\r\n"
        }
        let only = { (type: String, parts: [String]) in
            RawMessage.holdsOnlyCiphertext(Data(("From: a@example.com\r\n" + multipart(type, parts)).utf8))
        }
        let version = "Content-Type: application/pgp-encrypted\r\n\r\nVersion: 1"
        let file = "Content-Type: application/octet-stream; name=\"encrypted.asc\"\r\n\r\n\(Self.armor)"
        let text = "Content-Type: text/plain\r\n\r\n", html = "Content-Type: text/html\r\n\r\n"
        let block = text + Self.armor, htmlBlock = html + "<pre>\(Self.armor)</pre>"
        let blankHTML = html + "<div>&nbsp;<br></div>"
        let image = "Content-Type: image/png\r\n\r\nx"
        let forwarded = "Content-Type: message/rfc822\r\n\r\nSubject: Fwd\r\n\r\n\(Self.armor)"

        XCTAssertTrue(only("mixed", [version, file]))
        XCTAssertTrue(only("mixed", [file, version]))
        XCTAssertTrue(only("mixed", [text, version, file, blankHTML]))
        XCTAssertTrue(only("mixed", [multipart("alternative", [text, blankHTML]), version, file]))
        XCTAssertTrue(only("mixed", [multipart("encrypted", [version, file]), text]))
        XCTAssertTrue(only("alternative", [block, htmlBlock]))
        XCTAssertTrue(only("mixed", [multipart("alternative", [block, htmlBlock]), text]))

        for other in [text + "Regards", html + "<p>Regards</p>", html + "I <3 you", image, file, block, forwarded,
                      "Content-Type: text/plain; name=\"empty.txt\"\r\n\r\n"] {
            XCTAssertFalse(only("mixed", [version, file, other]), other)
            XCTAssertFalse(only("mixed", [other, version, file]), other)
            XCTAssertFalse(only("mixed", [multipart("encrypted", [version, file]), other]), other)
            XCTAssertFalse(only("mixed", [multipart("alternative", [block, htmlBlock]), other]), other)
        }
        XCTAssertFalse(only("mixed", [version, text + "See below:\r\n" + Self.armor]))
        XCTAssertFalse(only("mixed", [version, forwarded]))
        XCTAssertFalse(only("mixed", [forwarded, version]))
        XCTAssertFalse(only("alternative", [block, html + "<p>See below:</p><pre>\(Self.armor)</pre>"]))
        XCTAssertFalse(only("alternative", [text + "Hello", htmlBlock]))
        XCTAssertFalse(only("mixed", [text, file]), "an encrypted attachment without the version part")
        XCTAssertFalse(only("mixed", [forwarded]))
        XCTAssertFalse(only("mixed", [text, blankHTML]))
        XCTAssertFalse(only("mixed", []))
    }

    /// A crafted message must not overflow the stack; past the limit it is left as it is.
    func testHoldsOnlyCiphertext_stopsAtTheNestingLimit() {
        let nested = { (levels: Int) in
            Data((0..<levels).reversed().reduce("Content-Type: text/plain\r\n\r\n\(Self.armor)") {
                "Content-Type: multipart/mixed; boundary=\"b\($1)\"\r\n\r\n--b\($1)\r\n\($0)\r\n--b\($1)--\r\n"
            }.utf8)
        }
        XCTAssertTrue(RawMessage.holdsOnlyCiphertext(nested(RawMessage.nestingLimit - 1)))
        XCTAssertFalse(RawMessage.holdsOnlyCiphertext(nested(RawMessage.nestingLimit + 200)))
    }

    func testDecryptionFailureReason_namesTheHelperOnlyWhenXPCFailed() {
        let interrupted = NSError(domain: NSCocoaErrorDomain, code: NSXPCConnectionInterrupted)
        XCTAssertEqual(IncomingMessage.failureReason(interrupted), GPGXPCError.hostAppNotRunningMessage)
        XCTAssertEqual(IncomingMessage.failureReason(GPGXPCError.make(.gpgFailed, message: "No key.")),
                       "No key.")
        XCTAssertEqual(IncomingMessage.failureReason(
            NSError(domain: "other", code: 1, userInfo: [NSLocalizedDescriptionKey: "Other."])), "Other.")
    }
}

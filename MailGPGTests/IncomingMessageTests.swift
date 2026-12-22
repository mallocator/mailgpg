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

    func testDecodeMIMEWordsLeavesPlainTextAlone() {
        XCTAssertEqual(IncomingMessage.decodeMIMEWords("Plain subject"), "Plain subject")
    }

    // MARK: - Sender check

    private let alice = Signer(email: "alice@example.com", keyID: "AABBCCDD",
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

    func testDisplayedMessage_withoutAVerdictMailActsOnStaysWhole() throws {
        XCTAssertEqual(try displayed(.signatureInvalid(reason: "bad")), Self.signedMail)
        XCTAssertEqual(try displayed(.keyNotFound(keyID: "AAAAAAAA")), Self.signedMail)
    }
}

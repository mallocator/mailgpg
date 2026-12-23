// AutocryptHeaderTests.swift
// MailGPGTests

import XCTest
@testable import MailGPG

final class AutocryptHeaderTests: XCTestCase {

    /// A short stand-in for a transferable public key. The parser does not care
    /// what the bytes are, only that they decode.
    private let keyBytes = Data([0x99, 0x01, 0x0d, 0x04, 0xde, 0xad, 0xbe, 0xef])
    private var keydata: String { keyBytes.base64EncodedString() }

    func testParsesAddrAndKeydata() {
        let parsed = AutocryptHeader.parse("addr=alice@example.com; keydata=\(keydata)")
        XCTAssertEqual(parsed?.addr, "alice@example.com")
        XCTAssertEqual(parsed?.keyData, keyBytes)
    }

    func testAddrIsLowercased() {
        // Addresses are compared against the From header, which we lowercase too.
        let parsed = AutocryptHeader.parse("addr=Alice@Example.COM; keydata=\(keydata)")
        XCTAssertEqual(parsed?.addr, "alice@example.com")
    }

    func testPreferEncryptIsAccepted() {
        let parsed = AutocryptHeader.parse(
            "addr=alice@example.com; prefer-encrypt=mutual; keydata=\(keydata)")
        XCTAssertEqual(parsed?.keyData, keyBytes)
    }

    func testFoldedKeydataIsReassembled() {
        // Real headers are folded — CRLF plus a space — because the base64 of a
        // key runs past RFC 5322's 998-octet line limit.
        let folded = keydata.prefix(4) + "\r\n " + keydata.dropFirst(4)
        let parsed = AutocryptHeader.parse("addr=alice@example.com;\r\n keydata=\(folded)")
        XCTAssertEqual(parsed?.keyData, keyBytes)
    }

    func testUnderscoreAttributesAreIgnored() {
        let parsed = AutocryptHeader.parse(
            "addr=alice@example.com; _experimental=whatever; keydata=\(keydata)")
        XCTAssertEqual(parsed?.keyData, keyBytes)
    }

    func testUnknownCriticalAttributeRejectsTheHeader() {
        // Spec: an unrecognised attribute without an underscore prefix means the
        // header must be discarded, because it may change what the rest means.
        XCTAssertNil(AutocryptHeader.parse(
            "addr=alice@example.com; mustunderstand=1; keydata=\(keydata)"))
    }

    func testMissingAddrIsRejected() {
        XCTAssertNil(AutocryptHeader.parse("keydata=\(keydata)"))
    }

    func testMissingKeydataIsRejected() {
        XCTAssertNil(AutocryptHeader.parse("addr=alice@example.com"))
    }

    func testEmptyKeydataIsRejected() {
        XCTAssertNil(AutocryptHeader.parse("addr=alice@example.com; keydata="))
    }

    func testGarbageKeydataIsRejected() {
        XCTAssertNil(AutocryptHeader.parse("addr=alice@example.com; keydata=!!!!"))
    }

    func testEmptyHeaderIsRejected() {
        XCTAssertNil(AutocryptHeader.parse(""))
    }

    // MARK: - Choosing among a mail's headers (MGP-131)

    private func header(_ addr: String) -> String { "addr=\(addr); keydata=\(keydata)" }

    private func usable(_ values: [String]) -> AutocryptHeader.Parsed? {
        AutocryptHeader.usable(in: values, from: "alice@example.com")
    }

    func testValidHeaderAfterInvalidOneIsUsed() {
        XCTAssertEqual(usable(["addr=alice@example.com", header("alice@example.com")])?.keyData, keyBytes)
    }

    func testTwoValidHeadersAreBothDiscarded() {
        XCTAssertNil(usable([header("alice@example.com"), header("alice@example.com")]))
    }

    func testHeaderForAnotherAddressIsSkipped() {
        XCTAssertEqual(usable([header("eve@example.com"), header("alice@example.com")])?.addr, "alice@example.com")
        XCTAssertNil(usable([header("eve@example.com")]))
    }

    func testSingleValidHeaderIsUsed() {
        XCTAssertEqual(usable([header("alice@example.com")])?.keyData, keyBytes)
    }

    func testNoHeaderGivesNothing() {
        XCTAssertNil(usable([]))
    }

    // MARK: - Advertised key (MGP-62)

    private func secretKey(_ fingerprint: String, created: TimeInterval,
                           signing: KeyInfo.Signing = .available) -> KeyInfo {
        KeyInfo(fingerprint: fingerprint, keyID: String(fingerprint.suffix(8)),
                email: "me@example.com", name: "", trustLevel: .ultimate, validity: .ultimate,
                hasSecretKey: true, expiresAt: nil, createdAt: Date(timeIntervalSince1970: created),
                isRevoked: false, emails: ["me@example.com"], signing: signing)
    }

    /// GPG lists the older key first: the header must still advertise the key
    /// that signs, or recipients pin one key and see mail signed by another.
    func testAdvertisedKeyIsTheSigningKey() {
        let keys = [secretKey("OLD", created: 1_000), secretKey("NEW", created: 2_000)]
        for preferred in [nil, "OLD", "NEW"] {
            let signer = OutgoingMessage.signingKey(for: "me@example.com", in: keys, preferred: preferred)
            XCTAssertNotNil(signer)
            XCTAssertEqual(AutocryptHeader.key(for: "me@example.com", in: keys, preferred: preferred)?.fingerprint,
                           signer?.fingerprint)
        }
        XCTAssertEqual(AutocryptHeader.key(for: "me@example.com", in: keys, preferred: nil)?.fingerprint, "NEW")
    }

    func testKeyThatCannotSignIsNotAdvertised() {
        let keys = [secretKey("SIGNS", created: 1_000), secretKey("CANNOT", created: 2_000, signing: .expired)]
        for preferred in [nil, "CANNOT"] {
            XCTAssertEqual(AutocryptHeader.key(for: "me@example.com", in: keys, preferred: preferred)?.fingerprint,
                           "SIGNS")
        }
    }

    // MARK: - Outgoing header (MGP-91)

    func testFoldFollowedByWhitespaceIsSafe() {
        XCTAssertTrue(AutocryptHeader.foldsSafely("one line"))
        XCTAssertTrue(AutocryptHeader.foldsSafely("a\r\n b"))
        XCTAssertTrue(AutocryptHeader.foldsSafely("a\r\n\tb"))
        XCTAssertTrue(AutocryptHeader.foldsSafely("a\r\n b\r\n\tc"))
    }

    func testLoneLFFollowedByWhitespaceIsTolerated() {
        XCTAssertTrue(AutocryptHeader.foldsSafely("a\n b"))
    }

    func testLineBreakThatEndsTheFieldIsRefused() {
        XCTAssertFalse(AutocryptHeader.foldsSafely("a\r\nBcc: eve@example.com"))
        XCTAssertFalse(AutocryptHeader.foldsSafely("a\nBcc: eve@example.com"))
        XCTAssertFalse(AutocryptHeader.foldsSafely("a\r\n b\r\nBcc: eve@example.com"),
                       "a safe fold must not hide a later break")
        XCTAssertFalse(AutocryptHeader.foldsSafely("a\r\n\r\n body"))
    }

    func testBareCRIsRefused() {
        XCTAssertFalse(AutocryptHeader.foldsSafely("a\rb"))
        XCTAssertFalse(AutocryptHeader.foldsSafely("a\r b"), "whitespace does not make a bare CR a fold")
    }

    func testLineBreakAtTheEndIsRefused() {
        for ending in ["\r\n", "\n", "\r"] {
            XCTAssertFalse(AutocryptHeader.foldsSafely("a" + ending), ending.debugDescription)
        }
    }

    func testBuiltHeaderFoldsALongKeyAndReadsBack() throws {
        // Larger than an RSA-3072 key: unfolded, its base64 passes 998 octets.
        let key = Data((0..<2_000).map { UInt8($0 % 251) })
        XCTAssertGreaterThan(key.base64EncodedString().utf8.count, 998)

        let value = try XCTUnwrap(AutocryptHeader.value(for: "alice@example.com", keyData: key))
        XCTAssertTrue(value.hasPrefix("addr=alice@example.com; prefer-encrypt=nopreference;\r\n keydata="))

        let lines = "Autocrypt: \(value)".components(separatedBy: "\r\n")
        XCTAssertGreaterThan(lines.count, 2)
        for line in lines {
            XCTAssertLessThanOrEqual(line.utf8.count, 998)
        }

        XCTAssertEqual(AutocryptHeader.parse(value), .init(addr: "alice@example.com", keyData: key))
    }

    func testSenderCannotInjectAHeader() {
        XCTAssertNil(AutocryptHeader.value(for: "alice@example.com\r\nBcc: eve@example.com", keyData: keyBytes))
    }
}

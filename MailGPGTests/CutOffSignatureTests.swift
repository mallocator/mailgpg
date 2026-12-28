// CutOffSignatureTests.swift
// MailGPGTests – a signed, unencrypted PGP message whose end, the signature,
// was cut off, through real GPG (MGP-204).

import XCTest
@testable import MailGPG

final class CutOffSignatureTests: XCTestCase {

    private var homedir: TempGPGHomedir!
    private let text = "Text of the message"

    override func setUpWithError() throws {
        try super.setUpWithError()
        homedir = try TempGPGHomedir()
    }

    override func tearDownWithError() throws {
        homedir = nil
        try super.tearDownWithError()
    }

    private func gpg(_ args: String..., input: Data) throws -> Data {
        let (output, stderr, code) = try homedir.run(["--batch"] + args, input: input)
        XCTAssertEqual(code, 0, stderr)
        return output
    }

    private func signed() throws -> Data {
        try gpg("--sign", "--compress-algo", "none", input: Data(text.utf8))
    }

    /// The status of a mail with the packets as its PGP block; its text must show.
    private func status(of packets: Data) throws -> SecurityStatus {
        let armor = try XCTUnwrap(String(data: gpg("--enarmor", input: packets), encoding: .utf8))
            .replacingOccurrences(of: "PGP ARMORED FILE", with: "PGP MESSAGE")
        var result: (message: Data?, status: Data?, error: Error?)
        GPGServiceImpl(gnupgHome: homedir.path).decryptAndWait(data: Data("Subject: Hi\n\n\(armor)".utf8)) {
            result = ($0, $1, $2)
        }
        XCTAssertNil(result.error)
        let message = try XCTUnwrap(String(data: XCTUnwrap(result.message), encoding: .utf8))
        XCTAssertTrue(message.contains(text), message)
        return try xpcDecode(SecurityStatus.self, from: XCTUnwrap(result.status))
    }

    private func assertSignatureDamaged(_ packets: Data, line: UInt = #line) throws {
        let status = try status(of: packets)
        guard case .signatureInvalid(let reason, encrypted: false) = status else {
            return XCTFail("Expected .signatureInvalid, not encrypted, got \(status)", line: line)
        }
        XCTAssertTrue(reason.contains("damaged or missing"), reason, line: line)
    }

    func testCutInsideTheSignature_saysItIsDamaged() throws {
        try assertSignatureDamaged(signed().dropLast(100))
    }

    /// gpg doesn't even write NODATA then.
    func testCutRightBeforeTheSignature_saysItIsMissing() throws {
        let packets = try signed()
        let listing = try XCTUnwrap(String(data: gpg("--list-packets", input: packets), encoding: .utf8))
        let header = try XCTUnwrap(listing.components(separatedBy: "\n").first { $0.contains(" tag=2 ") })
        let offset = try XCTUnwrap(header.components(separatedBy: " ").first { $0.hasPrefix("off=") }
            .flatMap { Int($0.dropFirst(4)) })
        try assertSignatureDamaged(packets.prefix(offset))
    }

    func testCompleteSignature_isSigned() throws {
        guard case .signed = try status(of: signed()) else { return XCTFail("Expected .signed") }
    }

    func testNeverSigned_staysPlain() throws {
        XCTAssertEqual(try status(of: gpg("--store", input: Data(text.utf8))), .plain)
    }
}

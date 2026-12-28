// DecryptedSizeLimitTests.swift
// MailGPGTests – a small message that unpacks to a huge one must end in an
// error, not fill the memory of the helper, the extension and Mail.

import XCTest
@testable import MailGPG

final class DecryptedSizeLimitTests: XCTestCase {

    private var homedir: TempGPGHomedir!

    override func setUpWithError() throws { homedir = try TempGPGHomedir() }
    override func tearDownWithError() throws { homedir = nil }

    private func encrypt(_ args: [String] = [], input: Data? = nil) throws -> String {
        let (armor, stderr, code) = try homedir.run(
            ["--batch", "--armor", "--trust-model", "always", "--recipient", homedir.fingerprint,
             "--output", "-", "--encrypt"] + args, input: input)
        XCTAssertEqual(code, 0, "gpg encrypt failed: \(stderr)")
        return try XCTUnwrap(String(data: armor, encoding: .utf8))
    }

    private static func inline(_ armor: String) -> Data {
        Data("From: a@example.com\nContent-Type: text/plain\n\n\(armor)".utf8)
    }

    private func decrypt(_ message: Data, with service: GPGServiceImpl) -> (message: Data?, status: Data?, error: Error?) {
        var result: (Data?, Data?, Error?)
        service.decryptAndWait(data: message) { result = ($0, $1, $2) }
        return result
    }

    private func assertTooLarge(_ result: (message: Data?, status: Data?, error: Error?), _ name: String = "",
                                line: UInt = #line) {
        XCTAssertNil(result.message, name, line: line)
        XCTAssertNil(result.status, name, line: line)
        let reason = result.error?.localizedDescription ?? "no error"
        XCTAssertTrue(reason.contains("too large"), "\(name): \(reason)", line: line)
    }

    /// With the limit the app uses. gpg reads the zeros from a sparse file, so
    /// the test itself holds none of them.
    func testDecrypt_smallMessageThatUnpacksToAHugeOne_isTooLarge() throws {
        let zeros = URL(fileURLWithPath: homedir.path).appendingPathComponent("zeros")
        XCTAssertTrue(FileManager.default.createFile(atPath: zeros.path, contents: nil))
        let file = try FileHandle(forWritingTo: zeros)
        try file.truncate(atOffset: 300_000_000)
        try file.close()
        let message = Self.inline(try encrypt([zeros.path]))
        XCTAssertLessThan(message.count, 2_000_000)

        assertTooLarge(decrypt(message, with: GPGServiceImpl(gnupgHome: homedir.path)))
    }

    // MARK: - Around a small limit

    private static let limit = 1_000_000

    /// An inline-PGP message: `text` and each of `attachments` encrypted on their own.
    private func message(text: Int, attachments: [Data]) throws -> Data {
        let parts = ["Content-Type: text/plain\n\n" + (try encrypt(input: Data(repeating: 0x61, count: text)))]
            + (try attachments.enumerated().map { index, data in
                "Content-Type: application/octet-stream\n"
                    + "Content-Disposition: attachment; filename=\"\(index).bin.pgp\"\n\n" + (try encrypt(input: data))
            })
        return Data(("From: a@example.com\nContent-Type: multipart/mixed; boundary=\"MIXED\"\n\n"
            + parts.map { "--MIXED\n" + $0 }.joined(separator: "\n") + "\n--MIXED--\n").utf8)
    }

    func testDecrypt_theLimitCountsTextAndAttachmentsTogether() throws {
        let service = GPGServiceImpl(gnupgHome: homedir.path, decryptedSizeLimit: Self.limit)
        let quarter = Data(count: Self.limit / 4)
        let cases: [(name: String, text: Int, attachments: [Data], isTooLarge: Bool)] = [
            ("text at the limit", Self.limit, [], false),
            ("text one byte over", Self.limit + 1, [], true),
            ("one attachment over", 10, [Data(count: Self.limit)], true),
            ("three attachments and text at the limit", Self.limit / 4, [quarter, quarter, quarter], false),
            ("each attachment under, together over", 10, [quarter, quarter, quarter, quarter], true)
        ]
        for (name, text, attachments, isTooLarge) in cases {
            let result = decrypt(try message(text: text, attachments: attachments), with: service)
            if isTooLarge {
                assertTooLarge(result, name)
            } else {
                XCTAssertNil(result.error, name)
                let shown = try XCTUnwrap(result.message, name)
                XCTAssertGreaterThan(shown.count, text, name)
                for index in attachments.indices {
                    XCTAssertNotNil(shown.range(of: Data("filename=\"\(index).bin\"".utf8)), "\(name): \(index)")
                }
            }
        }
    }

    // MARK: - Real mail

    /// 25 MB, the most that many mail providers take, both ways to send it.
    func testDecrypt_largeRealAttachment_isKept() throws {
        var random = SystemRandomNumberGenerator()
        let words = (0..<25_000_000 / 8).map { _ in random.next() as UInt64 }
        let file = words.withUnsafeBytes { Data($0) }
        let service = GPGServiceImpl(gnupgHome: homedir.path)
        let encoded = Data(file.base64EncodedString(options: [.lineLength76Characters, .endLineWithLineFeed]).utf8)

        let entity = Data(("Content-Type: application/octet-stream; name=\"a.bin\"\n"
            + "Content-Transfer-Encoding: base64\n\n").utf8) + encoded
        let pgpMIME = Data(("From: a@example.com\nContent-Type: multipart/encrypted; "
            + "protocol=\"application/pgp-encrypted\"; boundary=\"ENC\"\n\n"
            + "--ENC\nContent-Type: application/pgp-encrypted\n\nVersion: 1\n"
            + "--ENC\nContent-Type: application/octet-stream\n\n\(try encrypt(input: entity))\n--ENC--\n").utf8)

        for (name, message) in ["PGP/MIME": pgpMIME, "inline": try message(text: 10, attachments: [file])] {
            let result = decrypt(message, with: service)
            XCTAssertNil(result.error, name)
            let shown = try XCTUnwrap(result.message, name)
            XCTAssertNotNil(shown.range(of: encoded), name)
        }
    }
}

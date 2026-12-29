// NestedPartsTests.swift
// MailGPGTests – a crafted message must not overflow the stack of the helper
// or of Mail with multiparts nested thousands deep.

import XCTest
@testable import MailGPG

final class NestedPartsTests: XCTestCase {

    private static let crashingDepth = 5_000
    /// The parts of this many multiparts sit at the last level that is read.
    private static let deepestRead = RawMessage.nestingLimit - 1

    private static let armor = "-----BEGIN PGP MESSAGE-----\n\nhEwD\n-----END PGP MESSAGE-----"
    private static let textPart = "Content-Type: text/plain\n\n" + armor
    /// Only a reader of the parts finds this block: the raw message has none.
    private static let base64TextPart = "Content-Type: text/plain\nContent-Transfer-Encoding: base64\n\n"
        + Data(armor.utf8).base64EncodedString()
    private static let attachmentPart = "Content-Type: application/octet-stream\n"
        + "Content-Disposition: attachment; filename=\"a.txt.pgp\"\n\nciphertext"

    /// `part` inside `levels` multiparts, each the only part of the one around it.
    private static func message(_ part: String, inside levels: Int) -> Data {
        let multiparts = (0..<levels).map { "Content-Type: multipart/mixed; boundary=b\($0)\n\n--b\($0)\n" }
        return Data(("From: a@example.com\n" + multiparts.joined() + part).utf8)
    }

    /// Runs `work` on a dispatch queue, as XPC does: the stack there is far
    /// smaller than the main thread's, where these messages fit.
    private func onDispatchQueue<T: Sendable>(_ work: @escaping @Sendable () -> T) async -> T {
        await withCheckedContinuation { continuation in
            DispatchQueue(label: "NestedPartsTests").async { continuation.resume(returning: work()) }
        }
    }

    private func decrypt(_ message: Data, in homedir: TempGPGHomedir) async -> (message: Data?, error: String?) {
        let path = homedir.path
        return await onDispatchQueue {
            var result: (Data?, String?)
            GPGServiceImpl(gnupgHome: path).decryptAndWait(data: message) { result = ($0, $2?.localizedDescription) }
            return result
        }
    }

    func testExtractPGPPayload_thousandsOfLevels_returns() async {
        let message = Self.message(Self.textPart, inside: Self.crashingDepth)
        let payload = await onDispatchQueue { GPGServiceImpl().extractPGPPayload(from: message) }
        XCTAssertEqual(payload, Data(Self.armor.utf8))
    }

    func testEncryptedAttachments_thousandsOfLevels_returns() async {
        let message = Self.message(Self.attachmentPart, inside: Self.crashingDepth)
        let count = await onDispatchQueue {
            GPGServiceImpl().encryptedAttachments(in: message, excluding: Data()).count
        }
        XCTAssertEqual(count, 0)
    }

    /// The extension and the helper stop at the same level: mail the one
    /// reports as encrypted, the other finds the block in.
    func testNestingLimit_isTheSameForEveryReader() {
        let svc = GPGServiceImpl()
        for (levels, isRead) in [(Self.deepestRead, true), (Self.deepestRead + 1, false)] {
            let text = Self.message(Self.base64TextPart, inside: levels)
            XCTAssertEqual(RawMessage.pgpContent(of: text).isEncrypted, isRead, "\(levels) levels")
            XCTAssertEqual(svc.extractPGPPayload(from: text), isRead ? Data(Self.armor.utf8) : text, "\(levels) levels")
            let attachment = Self.message(Self.attachmentPart, inside: levels)
            XCTAssertEqual(svc.encryptedAttachments(in: attachment, excluding: Data()).map(\.filename),
                           isRead ? ["a.txt"] : [], "\(levels) levels")
        }
    }

    /// Past the limit the block is still found in the raw message, and the
    /// result is the decrypted text alone.
    func testDecrypt_thousandsOfLevels_returnsTheDecryptedText() async throws {
        let homedir = try TempGPGHomedir()
        let (armor, stderr, code) = try homedir.run(
            ["--armor", "--trust-model", "always", "--encrypt", "--recipient", homedir.fingerprint],
            input: Data("Inline secret body".utf8))
        XCTAssertEqual(code, 0, "gpg encrypt failed: \(stderr)")
        let text = "Content-Type: text/plain\n\n" + (try XCTUnwrap(String(data: armor, encoding: .utf8)))
        let message = Self.message(text, inside: Self.crashingDepth)

        let (plain, error) = await decrypt(message, in: homedir)
        XCTAssertNil(error)
        let (headers, body) = GPGServiceImpl().splitMessage(try XCTUnwrap(plain))
        XCTAssertTrue(headers.contains("Content-Type: text/plain"), headers)
        XCTAssertEqual(String(data: body, encoding: .utf8), "Inline secret body")
    }

    /// A message that ends in no block at all is an error, not a crash.
    func testDecrypt_thousandsOfLevelsWithoutABlock_returnsAnError() async throws {
        let homedir = try TempGPGHomedir()
        let message = Self.message("Content-Type: text/plain\n\nNo block", inside: Self.crashingDepth)
        let (plain, error) = await decrypt(message, in: homedir)
        XCTAssertNil(plain)
        XCTAssertNotNil(error)
    }
}

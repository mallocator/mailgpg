// SignedMessageTests.swift
// MailGPGTests – a PGP message that is signed but not encrypted, read without
// the signer's key, through real GPG (MGP-200).

import XCTest
@testable import MailGPG

final class SignedMessageTests: XCTestCase {

    private var sender: TempGPGHomedir!
    private var reader: TempGPGHomedir!
    private let text = Data((1...200).map { "Line \($0) of the signed text\n" }.joined().utf8)

    override func setUpWithError() throws {
        try super.setUpWithError()
        sender = try TempGPGHomedir()
        reader = try TempGPGHomedir()
    }

    override func tearDownWithError() throws {
        sender = nil
        reader = nil
        try super.tearDownWithError()
    }

    /// What the sender's gpg writes for the text.
    private func output(_ args: String...) throws -> Data {
        let (output, stderr, code) = try sender.run(["--batch"] + args, input: text)
        XCTAssertEqual(code, 0, stderr)
        return output
    }

    private func armored(_ packets: Data) throws -> Data {
        let (armor, stderr, code) = try sender.run(["--batch", "--enarmor"], input: packets)
        XCTAssertEqual(code, 0, stderr)
        let block = try XCTUnwrap(String(data: armor, encoding: .utf8))
            .replacingOccurrences(of: "PGP ARMORED FILE", with: "PGP MESSAGE")
        return Data(block.utf8)
    }

    private func decrypt(_ block: Data) -> (text: String?, status: SecurityStatus?, error: Error?) {
        var result: (String?, SecurityStatus?, Error?)
        GPGServiceImpl(gnupgHome: reader.path).decryptAndWait(data: Data("Subject: Hi\n\n".utf8) + block) {
            result = ($0.flatMap { String(data: $0, encoding: .utf8) },
                      $1.flatMap { try? xpcDecode(SecurityStatus.self, from: $0) }, $2)
        }
        return result
    }

    private func assertRefused(_ block: Data, line: UInt = #line) {
        let (text, status, error) = decrypt(block)
        XCTAssertNil(text, line: line)
        XCTAssertNil(status, line: line)
        XCTAssertEqual((error as NSError?)?.code, GPGXPCError.gpgFailed.rawValue, line: line)
    }

    func testWithoutTheSignersKey_showsTheTextAndNamesTheMissingKey() throws {
        let (shown, status, error) = decrypt(try output("--sign", "--armor"))
        XCTAssertNil(error)
        guard case .keyNotFound(_, encrypted: false) = status else {
            return XCTFail("Expected .keyNotFound, not encrypted, got \(String(describing: status))")
        }
        XCTAssertEqual(status?.isDecrypted, false)
        XCTAssertTrue(try XCTUnwrap(shown).contains("Line 200 of the signed text"))
    }

    func testCutOffSignedMessage_isRefused() throws {
        let packets = try output("--sign", "--compress-algo", "none")
        for missing in [280, 2_000] { // in the signature, in the text
            assertRefused(try armored(packets.dropLast(missing)))
        }
    }

    /// With the signature ahead of the text, gpg reports the missing key also
    /// when the text is cut off, in the same status lines.
    func testCutOffTextAfterItsSignature_isRefused() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try text.write(to: file)
        defer { try? FileManager.default.removeItem(at: file) }
        let packets = try output("--detach-sign") + output("--store", "--compress-algo", "none", "--output", "-", file.path)
        XCTAssertGreaterThan(packets.count, text.count)
        assertRefused(try armored(packets.dropLast(1_000)))
    }

    func testDamagedEncryptedAndSignedMessage_isRefused() throws {
        let (key, _, _) = try reader.run(["--export", reader.fingerprint])
        let (_, stderr, code) = try sender.run(["--batch", "--import"], input: key)
        XCTAssertEqual(code, 0, stderr)
        var packets = try output("--sign", "--encrypt", "--trust-model", "always", "--recipient", reader.fingerprint)
        assertRefused(try armored(packets.dropLast(200)))
        packets[packets.count - 200] ^= 0xFF
        assertRefused(try armored(packets))
    }

    func testPasswordEncryptedMessageThatFails_isRefused() throws {
        // The reader's gpg gets a wrong password.
        let password = reader.path + "/password"
        try "wrong\n".write(toFile: password, atomically: true, encoding: .utf8)
        try "pinentry-mode loopback\npassphrase-file \(password)\n"
            .write(toFile: reader.path + "/gpg.conf", atomically: true, encoding: .utf8)
        let encrypt = ["--batch", "--pinentry-mode", "loopback", "--passphrase", "right", "--symmetric", "--armor"]
        for args in [encrypt, encrypt + ["--sign"]] {
            let (block, stderr, code) = try sender.run(args, input: text)
            XCTAssertEqual(code, 0, stderr)
            assertRefused(block)
        }
    }

    /// The lines gpg 2.5 wrote for a signed message, alone and with one more
    /// that says something else went wrong.
    func testOnlyMissingSignerKey_readsTheStatus() {
        let svc = GPGServiceImpl(gnupgHome: reader.path)
        let signed = """
            [GNUPG:] PLAINTEXT 62 1798247590 p
            [GNUPG:] NEWSIG
            [GNUPG:] ERRSIG 8F71641AA07AE616 22 10 00 1798247590 9 31D14B519D64E3FD397D8C988F71641AA07AE616
            [GNUPG:] NO_PUBKEY 8F71641AA07AE616
            [GNUPG:] FAILURE gpg-exit 33554433
            """
        XCTAssertTrue(svc.onlySignerKeyIsMissing(status: signed))
        XCTAssertFalse(svc.onlySignerKeyIsMissing(status: signed.replacingOccurrences(of: "PLAINTEXT", with: "X")))
        XCTAssertFalse(svc.onlySignerKeyIsMissing(status: signed.replacingOccurrences(of: "NO_PUBKEY", with: "X")))
        for line in ["ENC_TO 1111222233334444 18 0", "NEED_PASSPHRASE_SYM 9 3 8", "BEGIN_DECRYPTION",
                     "DECRYPTION_FAILED", "ERROR proc_pkt.plaintext 89_BAD_DATA", "NODATA 3", "UNEXPECTED 0",
                     "BADSIG 1122334455667788 x", "ERRSIG 1122334455667788 1 1 00 1798031421 5 -",
                     "FAILURE decrypt 11"] {
            XCTAssertFalse(svc.onlySignerKeyIsMissing(status: signed + "\n[GNUPG:] " + line), line)
        }
    }
}

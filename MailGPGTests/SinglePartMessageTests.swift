// SinglePartMessageTests.swift
// MailGPGTests – a mail whose only content is one attachment describes that
// attachment in its own headers (MGP-145). Through real GPG.

import XCTest
@testable import MailGPG

final class SinglePartMessageTests: XCTestCase {

    private var homedir: TempGPGHomedir!
    private var svc: GPGServiceImpl!

    /// The file name is on a folded line, as mail programs write long ones.
    private static let message = Data("""
        From: mailgpg-test@example.com
        To: mailgpg-test@example.com
        Content-Type: application/pdf; name="Salary.pdf"
        Content-Disposition: attachment;
         filename="Salary.pdf"
        Subject: Report
        content-description: Salary list
        Content-ID: <salary@example.com>
        Content-Transfer-Encoding: base64
        MIME-Version: 1.0

        JVBERi0xLjQK
        """.utf8)

    private static let described = [
        "content-type": "application/pdf; name=\"Salary.pdf\"",
        "content-disposition": "attachment; filename=\"Salary.pdf\"",
        "content-description": "Salary list",
        "content-id": "<salary@example.com>",
        "content-transfer-encoding": "base64",
    ]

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

    private func assertDescribed(_ entity: Data, line: UInt = #line) {
        for (name, value) in Self.described {
            XCTAssertEqual(RawMessage.headerValues(name, in: entity), [value], name, line: line)
        }
    }

    private func reconstruct(outer: String = "", inner: String) -> Data {
        svc.reconstructDecryptedMessage(
            original: Data("From: a@b\n\(outer)Content-Type: multipart/encrypted; boundary=\"X\"\n\n--X".utf8),
            plaintext: Data("Content-Type: application/pdf\r\n\(inner)\r\nbody".utf8))
    }

    func testEncrypt_hidesTheAttachmentAndDecryptBringsItBack() throws {
        var encrypted: Data?
        let encSem = DispatchSemaphore(value: 0)
        svc.encrypt(data: Self.message, recipientFingerprints: [homedir.fingerprint],
                    hiddenRecipientFingerprints: []) { data, error in
            XCTAssertNil(error)
            encrypted = data
            encSem.signal()
        }
        encSem.wait()
        let sent = try XCTUnwrap(encrypted)
        let text = try XCTUnwrap(String(data: sent, encoding: .utf8))
        XCTAssertFalse(text.contains("Salary"), text)
        XCTAssertFalse(text.contains("salary@"), text)
        XCTAssertEqual(RawMessage.headerValues("subject", in: sent), ["Report"])

        var decrypted: Data?
        let decSem = DispatchSemaphore(value: 0)
        svc.decrypt(data: sent) { data, _, error in
            XCTAssertNil(error)
            decrypted = data
            decSem.signal()
        }
        decSem.wait()
        let plain = try XCTUnwrap(decrypted)
        assertDescribed(plain)
        XCTAssertEqual(svc.splitMessage(plain).body, Data("JVBERi0xLjQK".utf8))
    }

    func testSign_coversTheAttachmentHeaders() throws {
        var signed: Data?
        let signSem = DispatchSemaphore(value: 0)
        svc.sign(data: Self.message, signerKeyID: homedir.fingerprint) { data, error in
            XCTAssertNil(error)
            signed = data
            signSem.signal()
        }
        signSem.wait()
        let sent = try XCTUnwrap(signed)
        for name in ["content-disposition", "content-description", "content-id"] {
            XCTAssertEqual(RawMessage.headerValues(name, in: sent), [], name)
        }
        let (part, signature) = try XCTUnwrap(RawMessage.signedParts(of: sent))
        assertDescribed(part)

        var status: SecurityStatus?
        let verifySem = DispatchSemaphore(value: 0)
        svc.verify(data: part, signature: signature) { data, error in
            XCTAssertNil(error)
            status = data.flatMap { try? xpcDecode(SecurityStatus.self, from: $0) }
            verifySem.signal()
        }
        verifySem.wait()
        guard case .signed = status else { return XCTFail("Expected .signed, got \(String(describing: status))") }
    }

    func testDecrypt_keepsADispositionFoundOnlyInside() {
        let result = reconstruct(inner: "Content-Disposition: attachment;\r\n filename=\"Salary.pdf\"\r\n")
        XCTAssertEqual(RawMessage.headerValues("content-disposition", in: result),
                       ["attachment; filename=\"Salary.pdf\""])
    }

    func testDecrypt_innerDispositionReplacesTheOuterOne() {
        let result = reconstruct(outer: "Content-Disposition: attachment;\n filename=\"outer.pdf\"\n",
                                 inner: "Content-Disposition: attachment; filename=\"inner.pdf\"\r\n")
        XCTAssertEqual(RawMessage.headerValues("content-disposition", in: result),
                       ["attachment; filename=\"inner.pdf\""])
    }

    /// Mail sent before MGP-145 has the file name only outside.
    func testDecrypt_keepsAnOuterDispositionTheInsideLacks() {
        let result = reconstruct(outer: "Content-Disposition: attachment; filename=\"old.pdf\"\n", inner: "")
        XCTAssertEqual(RawMessage.headerValues("content-disposition", in: result),
                       ["attachment; filename=\"old.pdf\""])
    }
}

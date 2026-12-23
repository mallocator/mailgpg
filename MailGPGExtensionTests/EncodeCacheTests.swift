// EncodeCacheTests.swift
// MailGPGExtensionTests

import MailKit
import XCTest

private final class ResentMessage: MEMessage {
    override var fromAddress: MEEmailAddress { MEEmailAddress(rawString: "Me <me@example.com>") }
    override var toAddresses: [MEEmailAddress] { [] }
    override var ccAddresses: [MEEmailAddress] { [] }
    override var bccAddresses: [MEEmailAddress] { [] }
    override var headers: [String: [String]]? { ["X-Universally-Unique-Identifier": ["MGP-107"]] }
    override var rawData: Data? { Data("From: Me <me@example.com>\r\nSubject: Hi\r\n\r\nHello".utf8) }
}

private final class SignOnly: MEComposeContext {
    override var shouldSign: Bool { true }
    override var shouldEncrypt: Bool { false }
}

private final class EncryptOnly: MEComposeContext {
    override var shouldSign: Bool { false }
    override var shouldEncrypt: Bool { true }
}

private final class SignAndEncrypt: MEComposeContext {
    override var shouldSign: Bool { true }
    override var shouldEncrypt: Bool { true }
}

private func makeFake<T: NSObject>(_ type: T.Type) -> T {
    (type as NSObject.Type).init() as! T
}

/// The settings and keys on the user's Mac, which change between two sends.
/// The "encoded" message names those it was made with and its number.
private final class FakeMac: @unchecked Sendable {
    var keys = [key("OLD", created: 1), key("NEW", created: 2)]
    var preferred: String? = "OLD"
    var hidesSubject = false
    private var encodes = 0

    static func key(_ fingerprint: String, created: TimeInterval) -> KeyInfo {
        KeyInfo(fingerprint: fingerprint, keyID: "ID", email: "me@example.com", name: "", trustLevel: .ultimate,
                validity: .full, hasSecretKey: true, expiresAt: nil, createdAt: Date(timeIntervalSince1970: created),
                isRevoked: false, emails: ["me@example.com"])
    }

    private func output(signer: String?, to recipients: [String]) -> Data {
        encodes += 1
        return Data("\(encodes) signer=\(signer ?? "-") to=\(recipients) hidden=\(hidesSubject)".utf8)
    }

    var helper: MessageSecurityHandler.Helper {
        MessageSecurityHandler.Helper(
            secretKeys: { self.keys },
            preferredKey: { self.preferred },
            hidesSubject: { self.hidesSubject },
            sign: { self.output(signer: $1, to: []) },
            encrypt: { self.output(signer: nil, to: $1.visible) },
            signAndEncrypt: { self.output(signer: $1, to: $2.visible) })
    }
}

final class EncodeCacheTests: XCTestCase {

    /// Mail doesn't report every closed window, so nothing else empties the
    /// cache of sent messages (MGP-107).
    func testEncodeCacheStaysWithinItsLimit() {
        let handler = MessageSecurityHandler()
        let keys = (0..<100).map { "message \($0)" }
        for key in keys {
            handler.storeEncodeResult(
                MEMessageEncodingResult(encodedMessage: nil, signingError: nil, encryptionError: nil), for: key)
        }
        XCTAssertEqual(keys.filter { handler.cachedEncodeResult(for: $0) != nil },
                       Array(keys.suffix(MessageSecurityHandler.encodeCacheLimit)))
    }

    private func send<C: MEComposeContext>(_ context: C.Type, with handler: MessageSecurityHandler) -> String? {
        let answered = expectation(description: "encode answered")
        nonisolated(unsafe) var encoded: Data?
        handler.encode(makeFake(ResentMessage.self), composeContext: makeFake(context)) {
            encoded = $0.encodedMessage?.rawData
            answered.fulfill()
        }
        wait(for: [answered], timeout: 10)
        return encoded.flatMap { String(data: $0, encoding: .utf8) }
    }

    /// Mail encodes one message several times: after the first, `encode`
    /// answers with the stored result, also with other messages sent meanwhile.
    func testRepeatedEncodeSharesTheResult() {
        let handler = MessageSecurityHandler(helper: FakeMac().helper)
        XCTAssertEqual(send(SignOnly.self, with: handler), "1 signer=OLD to=[] hidden=false")
        for other in 1..<MessageSecurityHandler.encodeCacheLimit {
            handler.storeEncodeResult(
                MEMessageEncodingResult(encodedMessage: nil, signingError: nil, encryptionError: nil), for: "\(other)")
        }
        for _ in 1...2 {
            XCTAssertEqual(send(SignOnly.self, with: handler), "1 signer=OLD to=[] hidden=false")
        }
    }

    /// The old result would send the subject readable (MGP-124).
    func testHidingTheSubjectEncodesEncryptedMailAfresh() {
        let mac = FakeMac()
        let handler = MessageSecurityHandler(helper: mac.helper)
        XCTAssertEqual(send(SignAndEncrypt.self, with: handler), #"1 signer=OLD to=["OLD"] hidden=false"#)
        mac.hidesSubject = true
        XCTAssertEqual(send(SignAndEncrypt.self, with: handler), #"2 signer=OLD to=["OLD"] hidden=true"#)
    }

    /// Mail that is only signed keeps its subject readable either way.
    func testHidingTheSubjectKeepsTheResultOfSignedMail() {
        let mac = FakeMac()
        let handler = MessageSecurityHandler(helper: mac.helper)
        let first = send(SignOnly.self, with: handler)
        mac.hidesSubject = true
        XCTAssertEqual(send(SignOnly.self, with: handler), first)
    }

    func testAnotherDefaultKeySignsAfresh() {
        let mac = FakeMac()
        let handler = MessageSecurityHandler(helper: mac.helper)
        XCTAssertEqual(send(SignOnly.self, with: handler), "1 signer=OLD to=[] hidden=false")
        mac.preferred = "NEW"
        XCTAssertEqual(send(SignOnly.self, with: handler), "2 signer=NEW to=[] hidden=false")
    }

    /// The signing key can change without the setting: here the keyring lost it.
    func testAnotherKeyInTheKeyringSignsAfresh() {
        let mac = FakeMac()
        let handler = MessageSecurityHandler(helper: mac.helper)
        XCTAssertEqual(send(SignOnly.self, with: handler), "1 signer=OLD to=[] hidden=false")
        mac.keys.removeFirst()
        XCTAssertEqual(send(SignOnly.self, with: handler), "2 signer=NEW to=[] hidden=false")
    }

    func testAnotherDefaultKeyEncryptsTheSentCopyAfresh() {
        let mac = FakeMac()
        let handler = MessageSecurityHandler(helper: mac.helper)
        XCTAssertEqual(send(EncryptOnly.self, with: handler), #"1 signer=- to=["OLD"] hidden=false"#)
        mac.preferred = "NEW"
        XCTAssertEqual(send(EncryptOnly.self, with: handler), #"2 signer=- to=["NEW"] hidden=false"#)
    }
}

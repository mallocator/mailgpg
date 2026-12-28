// EncodeCacheTests.swift
// MailGPGExtensionTests

import MailKit
import XCTest

private class ResentMessage: MEMessage {
    override var fromAddress: MEEmailAddress { MEEmailAddress(rawString: "Me <me@example.com>") }
    override var toAddresses: [MEEmailAddress] { [] }
    override var ccAddresses: [MEEmailAddress] { [] }
    override var bccAddresses: [MEEmailAddress] { [] }
    override var headers: [String: [String]]? { ["X-Universally-Unique-Identifier": ["MGP-107"]] }
    override var rawData: Data? { Data("From: Me <me@example.com>\r\nSubject: Hi\r\n\r\nHello".utf8) }
}

/// Plain mail from a compose window, which gave it the session header.
private final class SessionMessage: ResentMessage {
    static let id = UUID().uuidString

    override var headers: [String: [String]]? { ["X-Mailgpg-Sessionid": [Self.id]] }
    override var rawData: Data? {
        Data("Subject: Hi\r\nX-Mailgpg-Sessionid: \(Self.id)\r\nTo: a@example.com\r\n\r\nHello".utf8)
    }
}

/// Has a recipient, but no compose window that looked up the key.
private final class AddressedMessage: ResentMessage {
    override var toAddresses: [MEEmailAddress] { [MEEmailAddress(rawString: "alice@mgp152.invalid")] }
}

private final class Unsecured: MEComposeContext {
    override var shouldSign: Bool { false }
    override var shouldEncrypt: Bool { false }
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
    var failure: NSError?
    private var encodes = 0

    static func key(_ fingerprint: String, created: TimeInterval, canEncrypt: Bool = true,
                    canDecrypt: Bool = true) -> KeyInfo {
        KeyInfo(fingerprint: fingerprint, keyID: "ID", email: "me@example.com", name: "", trustLevel: .ultimate,
                validity: .full, hasSecretKey: true, expiresAt: nil, createdAt: Date(timeIntervalSince1970: created),
                isRevoked: false, emails: ["me@example.com"], canEncrypt: canEncrypt, canDecrypt: canDecrypt)
    }

    private func output(signer: String?, to recipients: [String]) throws -> Data {
        if let failure { throw failure }
        encodes += 1
        return Data("\(encodes) signer=\(signer ?? "-") to=\(recipients) hidden=\(hidesSubject)".utf8)
    }

    var helper: MessageSecurityHandler.Helper {
        MessageSecurityHandler.Helper(
            secretKeys: { self.keys },
            preferredKey: { self.preferred },
            hidesSubject: { self.hidesSubject },
            sign: { try self.output(signer: $1, to: []) },
            encrypt: { try self.output(signer: nil, to: $1.visible) },
            signAndEncrypt: { try self.output(signer: $1, to: $2.visible) })
    }
}

private extension XCTestCase {
    /// What `encode` answers. A second answer fails the test.
    func encode<M: MEMessage, C: MEComposeContext>(
        _ message: M.Type, _ context: C.Type, with handler: MessageSecurityHandler) -> MEMessageEncodingResult? {
        let answered = expectation(description: "encode answered")
        nonisolated(unsafe) var answer: MEMessageEncodingResult?
        handler.encode(makeFake(message), composeContext: makeFake(context)) {
            answer = $0
            answered.fulfill()
        }
        wait(for: [answered], timeout: 10)
        return answer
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
        encode(ResentMessage.self, context, with: handler)?.encodedMessage
            .flatMap { String(data: $0.rawData, encoding: .utf8) }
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

/// What Mail gets back on each path through `encode`: it sends the mail as
/// written when there is neither a message nor an error (MGP-152).
final class EncodeResultTests: XCTestCase {

    private func encode<M: MEMessage, C: MEComposeContext>(
        _ message: M.Type, _ context: C.Type, on mac: FakeMac = FakeMac()) throws -> MEMessageEncodingResult {
        try XCTUnwrap(encode(message, context, with: MessageSecurityHandler(helper: mac.helper)))
    }

    func testResultSaysWhatWasDone() throws {
        func check<C: MEComposeContext>(_ context: C.Type, signed: Bool, encrypted: Bool) throws {
            let result = try encode(ResentMessage.self, context)
            let message = try XCTUnwrap(result.encodedMessage, "\(context)")
            XCTAssertEqual(message.isSigned, signed, "\(context)")
            XCTAssertEqual(message.isEncrypted, encrypted, "\(context)")
            XCTAssertNil(result.signingError, "\(context)")
            XCTAssertNil(result.encryptionError, "\(context)")
        }
        try check(SignOnly.self, signed: true, encrypted: false)
        try check(EncryptOnly.self, signed: false, encrypted: true)
        try check(SignAndEncrypt.self, signed: true, encrypted: true)
    }

    func testPlainMailPassesThroughUnchanged() throws {
        let result = try encode(ResentMessage.self, Unsecured.self)
        XCTAssertNil(result.encodedMessage)
        XCTAssertNil(result.signingError)
        XCTAssertNil(result.encryptionError)
    }

    func testPlainMailLosesTheSessionHeaderOnly() throws {
        let result = try encode(SessionMessage.self, Unsecured.self)
        let message = try XCTUnwrap(result.encodedMessage)
        XCTAssertEqual(message.rawData, Data("Subject: Hi\r\nTo: a@example.com\r\n\r\nHello".utf8))
        XCTAssertFalse(message.isSigned)
        XCTAssertFalse(message.isEncrypted)
        XCTAssertNil(result.signingError)
        XCTAssertNil(result.encryptionError)
    }

    func testNoSigningKeyIsASigningError() throws {
        let mac = FakeMac()
        mac.keys = []
        let result = try encode(ResentMessage.self, SignAndEncrypt.self, on: mac)
        XCTAssertNil(result.encodedMessage)
        XCTAssertEqual(result.signingError.flatMap { GPGXPCError(nsError: $0) }, .keyNotFound)
        XCTAssertNil(result.encryptionError)
    }

    func testNoOwnKeyThatCanEncryptIsAnEncryptionError() throws {
        let mac = FakeMac()
        for key in [FakeMac.key("SIGNS", created: 1, canEncrypt: false),
                    FakeMac.key("OFFLINE", created: 1, canDecrypt: false)] {
            mac.keys = [key]
            let result = try encode(ResentMessage.self, SignAndEncrypt.self, on: mac)
            XCTAssertNil(result.encodedMessage)
            XCTAssertNil(result.signingError)
            XCTAssertEqual(result.encryptionError as NSError?, OutgoingMessage.noSentCopyKeyError(in: [key]))
        }
    }

    func testRefusedRecipientIsAnEncryptionError() throws {
        let result = try encode(AddressedMessage.self, SignAndEncrypt.self)
        XCTAssertNil(result.encodedMessage)
        XCTAssertNil(result.signingError)
        XCTAssertEqual((result.encryptionError as NSError?)?.code, 7, "no compose window is known")
    }

    /// The error goes to each thing Mail asked for.
    func testFailedEncodeIsAnError() throws {
        let mac = FakeMac()
        let failure = GPGXPCError.make(.gpgFailed, message: "gpg said no")
        mac.failure = failure
        func check<C: MEComposeContext>(_ context: C.Type, signing: NSError?, encryption: NSError?) throws {
            let result = try encode(ResentMessage.self, context, on: mac)
            XCTAssertNil(result.encodedMessage, "\(context)")
            XCTAssertEqual(result.signingError as NSError?, signing, "\(context)")
            XCTAssertEqual(result.encryptionError as NSError?, encryption, "\(context)")
        }
        try check(SignOnly.self, signing: failure, encryption: nil)
        try check(EncryptOnly.self, signing: nil, encryption: failure)
        try check(SignAndEncrypt.self, signing: failure, encryption: failure)
    }
}

// DraftEncryptionTests.swift
// MailGPGExtensionTests

import MailKit
import XCTest

/// A draft as Mail hands it to the extension. MailKit's classes have no public
/// initializer and keep no state of the test's, so the variants are subclasses.
private class Draft: MEMessage {
    static let id = "9A98D7C6-AE67-4104-93C2-29ABAD0BCECA"
    static let messageID = "<Draft.1@example.com>"
    /// The compose window every fake context belongs to.
    static let window = UUID()
    static let data = Data("Subject: Plan\r\nX-Apple-Auto-Saved: 1\r\n\r\nThe secret plan".utf8)

    override var fromAddress: MEEmailAddress { MEEmailAddress(rawString: "Me <me@example.com>") }
    override var toAddresses: [MEEmailAddress] { [MEEmailAddress(rawString: "alice@example.com")] }
    override var ccAddresses: [MEEmailAddress] { [] }
    override var bccAddresses: [MEEmailAddress] { [] }
    override var state: MEMessageState { .draft }
    override var headers: [String: [String]]? {
        ["X-Apple-Auto-Saved": ["1"], "X-Universally-Unique-Identifier": [Self.id],
         "Message-ID": [Self.messageID]]
    }
    override var rawData: Data? { Self.data }
}

private final class EncryptOn: MEComposeContext {
    override var contextID: UUID { Draft.window }
    override var originalMessage: MEMessage? { nil }
    override var shouldSign: Bool { true }
    override var shouldEncrypt: Bool { true }
}

private final class EncryptOff: MEComposeContext {
    override var contextID: UUID { Draft.window }
    override var originalMessage: MEMessage? { nil }
    override var shouldSign: Bool { true }
    override var shouldEncrypt: Bool { false }
}

private final class AllOff: MEComposeContext {
    override var contextID: UUID { Draft.window }
    override var originalMessage: MEMessage? { nil }
    override var shouldSign: Bool { false }
    override var shouldEncrypt: Bool { false }
}

/// The same window opened from the stored draft, which alone still names it.
private final class ReopenedOff: MEComposeContext {
    override var contextID: UUID { Draft.window }
    override var originalMessage: MEMessage? { makeFake(Draft.self) }
    override var shouldSign: Bool { true }
    override var shouldEncrypt: Bool { false }
}

/// The reply to a received mail that carries the draft's identifier.
private final class ReplyOff: MEComposeContext {
    override var contextID: UUID { Draft.window }
    override var originalMessage: MEMessage? { makeFake(ReceivedMail.self) }
    override var shouldEncrypt: Bool { false }
}

private final class ReceivedMail: Draft {
    override var state: MEMessageState { .received }
}

/// The draft as the send gate sees it when Mail names it in the raw headers only.
private final class RawOnly: Draft {
    override var headers: [String: [String]]? { [:] }
    override var rawData: Data? { Data("X-Universally-Unique-Identifier: \(Draft.id)\r\n\r\nText".utf8) }
}

/// The draft without Mail's identifier, as Mail can reopen it.
private final class MessageIDOnly: Draft {
    override var headers: [String: [String]]? { ["message-id": [" \(Draft.messageID) "]] }
}

/// A message Mail gives no identifier; its text quotes the draft's.
private final class Unnamed: Draft {
    override var headers: [String: [String]]? { nil }
    override var rawData: Data? {
        Data("Subject: Hi\r\n\r\nX-Universally-Unique-Identifier: \(Draft.id)".utf8)
    }
}

private final class Window<Message: MEMessage, Context: MEComposeContext>: MEComposeSession {
    override var sessionID: UUID { Draft.window }
    override var mailMessage: MEMessage { makeFake(Message.self) }
    override var composeContext: MEComposeContext { makeFake(Context.self) }
}

private func makeFake<T: NSObject>(_ type: T.Type) -> T {
    (type as NSObject.Type).init() as! T
}

private struct Refused: LocalizedError {
    var errorDescription: String? { "gpg said no" }
}

/// Encryption on: what Mail saves as a draft is encrypted to the user's own
/// key only, or not saved at all (MGP-99).
final class DraftEncryptionTests: XCTestCase {

    private static func key(_ email: String, canEncrypt: Bool = true, canDecrypt: Bool = true) -> KeyInfo {
        KeyInfo(fingerprint: "FPR-\(email)", keyID: "ID", email: email, name: "", trustLevel: .ultimate,
                validity: .full, hasSecretKey: true, expiresAt: nil, createdAt: nil, isRevoked: false,
                emails: [email], canEncrypt: canEncrypt, canDecrypt: canDecrypt)
    }

    /// Stands in for gpg: the "ciphertext" names the key it is encrypted to.
    private static func helper(keys: [KeyInfo], fails: Bool = false) -> DraftEncryption.Helper {
        DraftEncryption.Helper(
            secretKeys: { keys },
            preferredKey: { nil },
            encrypt: { _, fingerprint in
                if fails { throw Refused() }
                return Data("Subject: Plan\r\n\r\nencrypted to \(fingerprint)".utf8)
            })
    }

    private func encode<C: MEComposeContext>(
        _ context: C.Type, with handler: MessageSecurityHandler) -> MEMessageEncodingResult? {
        let answered = expectation(description: "encode answered")
        nonisolated(unsafe) var answer: MEMessageEncodingResult?
        let message = (Draft.self as NSObject.Type).init() as? Draft
        let composeContext = (context as NSObject.Type).init() as? C
        guard let message, let composeContext else { XCTFail("no fakes"); return nil }
        handler.encode(message, composeContext: composeContext) { result in
            answer = result
            answered.fulfill()
        }
        wait(for: [answered], timeout: 10)
        return answer
    }

    private func handler(keys: [KeyInfo] = [key("me@example.com")], fails: Bool = false) -> MessageSecurityHandler {
        MessageSecurityHandler(drafts: DraftEncryption(helper: Self.helper(keys: keys, fails: fails)))
    }

    func testDraftIsEncryptedToOwnKeyOnly() throws {
        let result = try XCTUnwrap(encode(EncryptOn.self, with: handler(
            keys: [Self.key("other@example.com"), Self.key("me@example.com")])))
        let saved = try XCTUnwrap(result.encodedMessage, "the draft was saved as Mail wrote it")
        XCTAssertEqual(saved.rawData, Data("Subject: Plan\r\n\r\nencrypted to FPR-me@example.com".utf8))
        XCTAssertTrue(saved.isEncrypted)
        XCTAssertFalse(saved.isSigned)
        XCTAssertNil(result.encryptionError)
    }

    func testDraftStaysAsItIsWithEncryptionOff() throws {
        for result in [encode(EncryptOff.self, with: handler()), encode(AllOff.self, with: handler())] {
            let result = try XCTUnwrap(result)
            XCTAssertNil(result.encodedMessage)
            XCTAssertNil(result.encryptionError)
        }
    }

    /// Mail saves a reopened draft right away, with the encryption button as the
    /// last message left it.
    func testEncryptedDraftStaysEncryptedWhenReopened() throws {
        let sameWindow = handler()
        _ = encode(EncryptOn.self, with: sameWindow)
        XCTAssertNotNil(try XCTUnwrap(encode(EncryptOff.self, with: sameWindow)).encodedMessage)

        let afterRestart = handler()
        afterRestart.noteDraft(Data("""
            X-Universally-Unique-Identifier: \(Draft.id)\r
            X-Apple-Mail-Remote-Attachments: NO\r
            \r
            ciphertext
            """.utf8))
        XCTAssertNotNil(try XCTUnwrap(encode(AllOff.self, with: afterRestart)).encodedMessage)
    }

    func testFailureIsAnErrorNotAReadableDraft() throws {
        let noKeys = [Self.key("me@example.com", canEncrypt: false)]
        let noSecretHalf = [Self.key("me@example.com", canDecrypt: false)]
        for (handler, reason) in [(handler(fails: true), "gpg said no"),
                                  (handler(keys: noSecretHalf), "secret half of your encryption subkey is not on this Mac"),
                                  (handler(keys: noKeys), "none of your own keys can encrypt")] {
            let result = try XCTUnwrap(encode(EncryptOn.self, with: handler))
            XCTAssertNil(result.encodedMessage)
            let message = try XCTUnwrap(result.encryptionError).localizedDescription
            XCTAssertTrue(message.contains("draft was not saved") && message.contains(reason), message)
            XCTAssertTrue(message.contains("turn off encryption"), message)

            // Which then works: the draft was never saved encrypted.
            let readable = try XCTUnwrap(encode(EncryptOff.self, with: handler))
            XCTAssertNil(readable.encryptionError)
        }
    }

    /// Turning encryption off does not help a draft that stays encrypted.
    func testFailureOfAnEncryptedDraftDoesNotAdviseTurningEncryptionOff() throws {
        let handler = handler(fails: true)
        handler.noteDraft(Data("""
            X-Universally-Unique-Identifier: \(Draft.id)\r
            X-Apple-Auto-Saved: 1\r
            \r
            ciphertext
            """.utf8))
        let result = try XCTUnwrap(encode(EncryptOff.self, with: handler))
        XCTAssertNil(result.encodedMessage)
        let message = try XCTUnwrap(result.encryptionError).localizedDescription
        XCTAssertFalse(message.contains("turn off encryption"), message)
    }

    /// "Hide subject line" leaves "..." outside, and Mail reopens a draft with
    /// the outer subject: the real one would be lost.
    func testDraftKeepsItsSubjectOutside() async {
        var helper = Self.helper(keys: [Self.key("me@example.com")])
        helper.encrypt = { _, _ in Data("From: me@example.com\r\nSubject: ...\r\n\r\nciphertext".utf8) }
        let drafts = DraftEncryption(helper: helper)
        let result = await drafts.encode(
            Draft.data, draft: .init(ids: [Draft.id], context: nil), sender: "me@example.com")
        XCTAssertEqual(result.encodedMessage?.rawData,
                       Data("Subject: Plan\r\nFrom: me@example.com\r\n\r\nciphertext".utf8))
    }

    // MARK: - Sending with the lock off (MGP-210)

    /// What Mail is told when the user sends `message` from a window with `context`.
    private func refusal<M: MEMessage, C: MEComposeContext>(
        _ message: M.Type, _ context: C.Type, drafts: DraftEncryption) -> NSError? {
        let handler = ComposeSessionHandler()
        handler.drafts = drafts
        let answered = expectation(description: "send gate answered")
        nonisolated(unsafe) var answer: Error?
        handler.allowMessageSendForSession(makeFake(Window<M, C>.self)) { error in
            answer = error
            answered.fulfill()
        }
        wait(for: [answered], timeout: 10)
        return answer as NSError?
    }

    private func savedEncrypted(defaults: UserDefaults? = nil) -> DraftEncryption {
        let drafts = DraftEncryption(helper: Self.helper(keys: [Self.key("me@example.com")]), defaults: defaults)
        _ = encode(EncryptOn.self, with: MessageSecurityHandler(drafts: drafts))
        return drafts
    }

    func testEncryptedDraftIsNotSentReadableWithoutAWarning() throws {
        let drafts = savedEncrypted()
        for error in [refusal(Draft.self, EncryptOff.self, drafts: drafts),
                      refusal(Draft.self, AllOff.self, drafts: drafts)] {
            let error = try XCTUnwrap(error, "the draft went out readable")
            XCTAssertEqual(error.domain, MEComposeSessionErrorDomain)
            XCTAssertTrue(error.localizedDescription.contains("turn on the lock"), error.localizedDescription)
        }
        XCTAssertNil(refusal(Draft.self, EncryptOn.self, drafts: drafts), "encrypted, so nothing to warn about")
    }

    func testMailThatWasNeverAnEncryptedDraftIsSent() {
        let drafts = DraftEncryption(helper: Self.helper(keys: [Self.key("me@example.com")]))
        _ = encode(EncryptOff.self, with: MessageSecurityHandler(drafts: drafts))
        XCTAssertNil(refusal(Draft.self, EncryptOff.self, drafts: drafts), "saved readable")

        drafts.remember(.init(ids: [Draft.id], context: nil))
        XCTAssertNil(refusal(Unnamed.self, EncryptOff.self, drafts: drafts), "the text only quotes the header")
        XCTAssertNil(refusal(Unnamed.self, ReplyOff.self, drafts: drafts), "a reply is not the draft")
    }

    /// A new instance reads what the last one stored, as after a restart of Mail.
    func testEncryptedDraftIsRecognisedAfterARestart() throws {
        let suite = "DraftEncryptionTests.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        _ = savedEncrypted(defaults: defaults)

        let restarted = { DraftEncryption(defaults: defaults) }
        XCTAssertNotNil(refusal(Draft.self, EncryptOff.self, drafts: restarted()))
        XCTAssertNotNil(refusal(RawOnly.self, EncryptOff.self, drafts: restarted()))
        XCTAssertNotNil(refusal(MessageIDOnly.self, EncryptOff.self, drafts: restarted()))
        XCTAssertNotNil(refusal(Unnamed.self, ReopenedOff.self, drafts: restarted()))
        XCTAssertNil(refusal(Unnamed.self, EncryptOff.self, drafts: restarted()))
    }

    /// Mail can name the draft when its window opens and no longer at the send.
    func testWindowStaysTiedToItsDraftUntilItCloses() {
        let drafts = DraftEncryption()
        drafts.remember(.init(ids: [Draft.id], context: nil))
        let handler = ComposeSessionHandler()
        handler.isAutocryptEnabled = { false }
        handler.drafts = drafts
        handler.mailComposeSessionDidBegin(makeFake(Window<Draft, EncryptOff>.self))
        XCTAssertNotNil(refusal(Unnamed.self, EncryptOff.self, drafts: drafts))
        handler.mailComposeSessionDidEnd(makeFake(Window<Draft, EncryptOff>.self))
        XCTAssertNil(refusal(Unnamed.self, EncryptOff.self, drafts: drafts))
    }

    /// Every save can bring a new Message-ID; the draft's own identifier must outlast them.
    func testManySavesDoNotForgetTheDraft() {
        let drafts = DraftEncryption()
        drafts.remember(.init(ids: ["old"], context: nil))
        for save in 0..<DraftEncryption.idLimit {
            drafts.remember(.init(ids: [Draft.id, "<\(save)@example.com>"], context: nil))
        }
        XCTAssertNotNil(refusal(Draft.self, EncryptOff.self, drafts: drafts))
        XCTAssertFalse(drafts.applies(to: .init(ids: ["old"], context: nil), shouldEncrypt: false),
                       "the list grows without end")
    }

    /// The mark hangs Mail while it saves a draft with an attachment.
    func testDecodedDraftIsNotMarkedEncrypted() {
        let decoded = DraftEncryption.decoded(Draft.data)
        XCTAssertEqual(decoded.rawData, Draft.data)
        XCTAssertFalse(decoded.securityInformation.isEncrypted)
    }
}

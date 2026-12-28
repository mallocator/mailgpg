// RecipientRecheckTests.swift
// MailGPGExtensionTests

import MailKit
import XCTest

private let bob = "bob@mgp227.invalid"
private let carol = "carol@mgp227.invalid"
private let windowID = UUID()

private final class Window: MEComposeSession {
    override var sessionID: UUID { windowID }
}

/// Carol is a Bcc recipient.
private final class MessageToBob: MEMessage {
    override var fromAddress: MEEmailAddress { MEEmailAddress(rawString: "Me <me@example.com>") }
    override var toAddresses: [MEEmailAddress] { [MEEmailAddress(rawString: "Bob <\(bob)>")] }
    override var ccAddresses: [MEEmailAddress] { [] }
    override var bccAddresses: [MEEmailAddress] { [MEEmailAddress(rawString: carol)] }
    override var headers: [String: [String]]? {
        ["X-Universally-Unique-Identifier": ["MGP-227"], "X-Mailgpg-Sessionid": [windowID.uuidString]]
    }
    override var rawData: Data? { Data("From: Me <me@example.com>\r\nSubject: Hi\r\n\r\nHello".utf8) }
}

private final class Encrypt: MEComposeContext {
    override var shouldSign: Bool { false }
    override var shouldEncrypt: Bool { true }
}

private func makeFake<T: NSObject>(_ type: T.Type) -> T {
    (type as NSObject.Type).init() as! T
}

private func key(_ fingerprint: String, for address: String, expired: Bool = false, revoked: Bool = false,
                 verified: Bool = false) -> KeyInfo {
    KeyInfo(fingerprint: fingerprint, keyID: fingerprint, email: address, name: "", trustLevel: .unknown,
            validity: .unknown, hasSecretKey: false, expiresAt: expired ? .distantPast : nil, createdAt: nil,
            isRevoked: revoked, emails: [address], addressValidity: verified ? [address: .full] : [:])
}

/// The keyring as it is when Mail encodes, and how often gpg encrypted.
private final class Keyring: @unchecked Sendable {
    var keys = [key("BOB", for: bob), key("CAROL", for: carol)]
    var failure: NSError?
    var encrypts = 0
}

/// The keys can change between writing and Send, or before Mail tries a send
/// again (MGP-227).
final class RecipientRecheckTests: XCTestCase {

    private let suite = "RecipientRecheckTests.\(UUID().uuidString)"
    private lazy var defaults = UserDefaults(suiteName: suite)!
    private lazy var correspondents = CorrespondentStore(defaults: defaults)
    private let keyring = Keyring()
    private var state = ComposeSessionState()
    private lazy var handler = MessageSecurityHandler(helper: MessageSecurityHandler.Helper(
        publicKeys: { [keyring] in
            if let failure = keyring.failure { throw failure }
            return keyring.keys
        },
        correspondents: correspondents,
        secretKeys: { [key("ME", for: "me@example.com")] },
        preferredKey: { nil },
        hidesSubject: { false },
        encrypt: { [keyring] _, recipients in
            keyring.encrypts += 1
            return Data("\(keyring.encrypts) to=\(recipients.visible) hidden=\(recipients.hidden)".utf8)
        }))

    /// The window looked up both keys while the message was written.
    override func setUp() {
        super.setUp()
        state = ComposeStateStore.shared.register(makeFake(Window.self))
        state.recipientKeyStatus = [bob: .found, carol: .found]
        state.recipientKeys = [bob: keyring.keys[0], carol: keyring.keys[1]]
        correspondents.pin(fingerprint: "BOB", for: bob)
        correspondents.pin(fingerprint: "CAROL", for: carol)
    }

    override func tearDown() {
        ComposeStateStore.shared.remove(windowID)
        defaults.removePersistentDomain(forName: suite)
        super.tearDown()
    }

    /// The encrypted mail, or the code of the error that stopped it.
    private func send() throws -> (mail: String?, error: Int?) {
        let answered = expectation(description: "encode answered")
        nonisolated(unsafe) var answer: MEMessageEncodingResult?
        handler.encode(makeFake(MessageToBob.self), composeContext: makeFake(Encrypt.self)) {
            answer = $0
            answered.fulfill()
        }
        wait(for: [answered], timeout: 10)
        let result = try XCTUnwrap(answer)
        return (result.encodedMessage.flatMap { String(data: $0.rawData, encoding: .utf8) },
                (result.encryptionError as NSError?)?.code)
    }

    /// Fails unless the change stops both a first send and a retry of a mail
    /// already encrypted.
    private func assertStops(_ code: Int, after change: () -> Void, line: UInt = #line) throws {
        let before = keyring.keys
        change()
        let changed = keyring.keys
        let first = try send()
        XCTAssertNil(first.mail, "first send", line: line)
        XCTAssertEqual(first.error, code, "first send", line: line)

        keyring.keys = before
        XCTAssertNotNil(try send().mail, line: line)
        keyring.keys = changed
        let retry = try send()
        XCTAssertNil(retry.mail, "retry", line: line)
        XCTAssertEqual(retry.error, code, "retry", line: line)
    }

    func testUnchangedKeysSendAndTheRetryGetsTheStoredMail() throws {
        for _ in 1...2 {
            XCTAssertEqual(try send().mail, #"1 to=["BOB", "ME"] hidden=["CAROL"]"#)
        }
    }

    func testReplacedKeyStopsTheSend() throws {
        try assertStops(5) { keyring.keys[0] = key("NEW", for: bob) }
    }

    func testReplacedKeyOfABccRecipientStopsTheSend() throws {
        try assertStops(5) { keyring.keys[1] = key("NEW", for: carol) }
    }

    /// The weekly check found that Bob's mail domain publishes another key; the
    /// old one is still in the keyring.
    func testKeyTheMailDomainReplacedStopsTheSend() throws {
        XCTAssertNotNil(try send().mail)
        keyring.keys.append(key("NEW", for: bob))
        XCTAssertNotNil(try send().mail, "another key for the address doesn't shadow the one in use")
        defaults.set([bob: "NEW"], forKey: CorrespondentStore.Name.replacements)
        let stopped = try send()
        XCTAssertNil(stopped.mail)
        XCTAssertEqual(stopped.error, 5)
    }

    func testRevokedKeyStopsTheSend() throws {
        try assertStops(9) { keyring.keys[0] = key("BOB", for: bob, revoked: true) }
    }

    func testExpiredKeyStopsTheSend() throws {
        try assertStops(3) { keyring.keys[0] = key("BOB", for: bob, expired: true) }
    }

    func testDeletedKeyStopsTheSend() throws {
        try assertStops(3) { keyring.keys.remove(at: 0) }
    }

    /// Verifying a replacement accepts it, also for the window already open.
    func testVerifiedReplacementSends() throws {
        state.recipientKeyStatus[bob] = .keyChanged
        keyring.keys[0] = key("NEW", for: bob)
        XCTAssertEqual(try send().error, 5)
        keyring.keys[0] = key("NEW", for: bob, verified: true)
        XCTAssertEqual(try send().mail, #"1 to=["NEW", "ME"] hidden=["CAROL"]"#)
        XCTAssertEqual(correspondents.pinnedFingerprint(for: bob), "NEW")
    }

    /// The keyring can't stand in for a lookup that hasn't ended or that failed.
    func testUnfinishedAndFailedLookupsStillStopTheSend() throws {
        for (status, code) in [(RecipientKeyStatus.loading, 4), (nil, 4), (.lookupFailed("no gpg"), 10)] {
            state.recipientKeyStatus[bob] = status
            XCTAssertEqual(try send().error, code)
        }
        XCTAssertEqual(keyring.encrypts, 0)
    }

    func testUnreadableKeyringStopsTheSend() throws {
        XCTAssertNotNil(try send().mail)
        let failure = GPGXPCError.make(.gpgFailed, message: "gpg said no")
        keyring.failure = failure
        let stopped = try send()
        XCTAssertNil(stopped.mail)
        XCTAssertEqual(stopped.error, failure.code)
    }
}

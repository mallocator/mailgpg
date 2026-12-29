// HandlerIsolationTests.swift
// MailGPGExtensionTests

import MailKit
import XCTest

@objc private protocol PingHostProtocol {
    func ping(reply: @escaping (String?, Error?) -> Void)
}

/// Stands in for a helper that finds no gpg until it is installed.
private nonisolated final class PingHost: NSObject, NSXPCListenerDelegate, PingHostProtocol, @unchecked Sendable {
    let listener = NSXPCListener.anonymous()
    private let lock = NSLock()
    private var installed = false
    var isGPGInstalled: Bool {
        get { lock.withLock { installed } }
        set { lock.withLock { installed = newValue } }
    }

    override init() {
        super.init()
        listener.delegate = self
        listener.resume()
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.exportedInterface = NSXPCInterface(with: PingHostProtocol.self)
        connection.exportedObject = self
        connection.resume()
        return true
    }

    func ping(reply: @escaping (String?, Error?) -> Void) {
        if isGPGInstalled { reply("gpg", nil) } else { reply(nil, GPGXPCError.make(.gpgNotFound)) }
    }
}

/// MailKit gives its session and message classes no public initializer, so the
/// tests create these subclasses through `NSObject.init`. They answer without
/// stored state, which that initializer would not set up.
private final class FakeSession: MEComposeSession {
    private static let id = UUID()

    override var sessionID: UUID { Self.id }
    override var mailMessage: MEMessage { makeFake(FakeMessage.self) }
    override var composeContext: MEComposeContext { makeFake(FakeContext.self) }
}

/// No sender and no recipients, so no handler has a key to ask the helper for.
private final class FakeMessage: MEMessage {
    override var fromAddress: MEEmailAddress { MEEmailAddress(rawString: "") }
    override var toAddresses: [MEEmailAddress] { [] }
    override var ccAddresses: [MEEmailAddress] { [] }
    override var bccAddresses: [MEEmailAddress] { [] }
    override var allRecipientAddresses: [MEEmailAddress] { [] }
    override var headers: [String: [String]]? { nil }
    override var rawData: Data? { nil }
}

/// Mail sent from work@example.com, and from private@example.net after the
/// user picked that account in the same compose window.
private final class WorkMessage: MEMessage {
    override var fromAddress: MEEmailAddress { MEEmailAddress(rawString: "Me <Work@example.com>") }
}

private final class PrivateMessage: MEMessage {
    override var fromAddress: MEEmailAddress { MEEmailAddress(rawString: "Me <private@example.net>") }
}

private let switchedSessionID = UUID()

private final class WorkSession: MEComposeSession {
    override var sessionID: UUID { switchedSessionID }
    override var mailMessage: MEMessage { makeFake(WorkMessage.self) }
}

private final class PrivateSession: MEComposeSession {
    override var sessionID: UUID { switchedSessionID }
    override var mailMessage: MEMessage { makeFake(PrivateMessage.self) }
}

private final class OtherSession: MEComposeSession {
    private static let id = UUID()

    override var sessionID: UUID { Self.id }
}

/// `shouldEncrypt` keeps the annotations from listing the local keys, which
/// would call the installed helper.
private final class FakeContext: MEComposeContext {
    private static let id = UUID()

    override var contextID: UUID { Self.id }
    override var originalMessage: MEMessage? { nil }
    override var shouldSign: Bool { false }
    override var shouldEncrypt: Bool { true }
}

/// A window with one recipient, whose key the handler looks up.
private final class RecipientSession: MEComposeSession {
    private static let id = UUID()

    override var sessionID: UUID { Self.id }
    override var mailMessage: MEMessage { makeFake(RecipientMessage.self) }
    override var composeContext: MEComposeContext { makeFake(FakeContext.self) }
}

/// The same window before encryption is on, when only the local keys are listed.
private final class PlainRecipientSession: MEComposeSession {
    private static let id = UUID()

    override var sessionID: UUID { Self.id }
    override var mailMessage: MEMessage { makeFake(RecipientMessage.self) }
    override var composeContext: MEComposeContext { makeFake(PlainContext.self) }
}

private final class RecipientMessage: MEMessage {
    override var allRecipientAddresses: [MEEmailAddress] { [MEEmailAddress(rawString: "bob@mgp146.invalid")] }
}

private final class PlainContext: MEComposeContext {
    override var shouldEncrypt: Bool { false }
}

/// A window with a sender, so a prepared Autocrypt header fits its From address.
private final class AutocryptSession: MEComposeSession {
    private static let id = UUID()

    override var sessionID: UUID { Self.id }
    override var mailMessage: MEMessage { makeFake(AutocryptMessage.self) }
}

private final class AutocryptMessage: MEMessage {
    override var fromAddress: MEEmailAddress { MEEmailAddress(rawString: "Me <me@example.com>") }
}

private func makeFake<T: NSObject>(_ type: T.Type) -> T {
    (type as NSObject.Type).init() as! T
}

/// Mail creates the extension and calls its handlers on XPC queues, never the
/// main thread. In Swift 6 a main-actor method checks its thread at runtime, so
/// a handler that became main-actor crashes the test process here (MGP-68).
///
/// The check sits in the Objective-C entry points Mail uses, so main-actor
/// protocols are called by selector: a direct Swift call would not compile.
final class HandlerIsolationTests: XCTestCase {

    private func onXPCQueue(_ body: @escaping @Sendable () -> Void) {
        let returned = expectation(description: "handlers returned")
        DispatchQueue(label: "HandlerIsolationTests.xpc").async {
            dispatchPrecondition(condition: .notOnQueue(.main))
            body()
            returned.fulfill()
        }
        wait(for: [returned], timeout: 10)
    }

    func testMailExtensionHandsOutHandlers() {
        onXPCQueue {
            let mailExtension = (MailExtension.self as NSObject.Type).init()
            let session = makeFake(FakeSession.self)

            let compose = mailExtension.perform(#selector(MEExtension.handler(for:)), with: session)
            XCTAssertTrue(compose?.takeUnretainedValue() is ComposeSessionHandler)
            let actions = mailExtension.perform(#selector(MEExtension.handlerForMessageActions))
            XCTAssertTrue(actions?.takeUnretainedValue() is MessageActionHandler)
            let security = mailExtension.perform(#selector(MEExtension.handlerForMessageSecurity))
            XCTAssertTrue(security?.takeUnretainedValue() is MessageSecurityHandler)
        }
    }

    func testComposeSessionHandlerAnswers() {
        let annotated = expectation(description: "addresses annotated")
        let sendAllowed = expectation(description: "send allowed")
        onXPCQueue {
            let handler = (ComposeSessionHandler.self as NSObject.Type).init()
            let session = makeFake(FakeSession.self)

            _ = handler.perform(#selector(MEComposeSessionHandler.mailComposeSessionDidBegin(_:)), with: session)
            XCTAssertNotNil(ComposeStateStore.shared.state(for: session.sessionID))

            let headers = handler.perform(
                #selector(MEComposeSessionHandler.additionalHeaders(for:)), with: session)?
                .takeUnretainedValue() as? [String: [String]]
            XCTAssertEqual(headers?["X-MailGPG-SessionID"], [session.sessionID.uuidString])

            let annotations: @convention(block) (NSDictionary) -> Void = { _ in annotated.fulfill() }
            _ = handler.perform(
                #selector(MEComposeSessionHandler.annotateAddressesForSession(_:completion:)),
                with: session, with: annotations)

            let sendError: @convention(block) (NSError?) -> Void = { error in
                XCTAssertNil(error)
                sendAllowed.fulfill()
            }
            _ = handler.perform(
                #selector(MEComposeSessionHandler.allowMessageSendForSession(_:completion:)),
                with: session, with: sendError)

            _ = handler.perform(#selector(MEComposeSessionHandler.mailComposeSessionDidEnd(_:)), with: session)
            XCTAssertNil(ComposeStateStore.shared.state(for: session.sessionID))
        }
        wait(for: [annotated, sendAllowed], timeout: 10)
    }

    /// The header is built when the window opens; after a From change it would
    /// name the old address and key (MGP-102).
    func testAutocryptHeaderIsLeftOutAfterFromChanges() throws {
        let work = makeFake(WorkSession.self)
        let state = ComposeStateStore.shared.register(work)
        defer { ComposeStateStore.shared.remove(switchedSessionID) }
        let header = try XCTUnwrap(AutocryptHeader.value(for: "work@example.com", keyData: Data([0x99, 0x01])))
        state.autocryptHeader = header

        let handler = ComposeSessionHandler()
        handler.isAutocryptEnabled = { true }
        XCTAssertEqual(handler.additionalHeaders(for: work)["Autocrypt"], [header])
        let switched = handler.additionalHeaders(for: makeFake(PrivateSession.self))
        XCTAssertNil(switched["Autocrypt"])
        XCTAssertEqual(switched["X-MailGPG-SessionID"], [switchedSessionID.uuidString])
    }

    /// A broken gpg.conf showed as recipients without a key (MGP-146).
    func testFailedLookupNamesTheReasonAndNotAMissingKey() async {
        let reason = "GnuPG rejects its configuration."
        let handler = ComposeSessionHandler()
        handler.lookupKey = { _ in throw GPGXPCError.make(.gpgFailed, message: reason) }
        handler.listPublicKeys = { throw GPGXPCError.make(.gpgFailed, message: reason) }
        for session in [makeFake(RecipientSession.self), makeFake(PlainRecipientSession.self)] {
            let state = ComposeStateStore.shared.register(session)
            defer { ComposeStateStore.shared.remove(session.sessionID) }
            _ = await handler.annotateAddressesForSession(session)
            XCTAssertEqual(state.recipientKeyStatus, ["bob@mgp146.invalid": .lookupFailed(reason)])
            XCTAssertEqual(state.encryption, .unavailable(reason))
        }

        handler.lookupKey = { _ in nil }
        let session = makeFake(RecipientSession.self)
        let state = ComposeStateStore.shared.register(session)
        defer { ComposeStateStore.shared.remove(session.sessionID) }
        _ = await handler.annotateAddressesForSession(session)
        XCTAssertEqual(state.recipientKeyStatus, ["bob@mgp146.invalid": .notFound])
        XCTAssertEqual(state.encryption, .unavailable("Some recipients have no usable key."))
    }

    /// Looks up bob@mgp146.invalid with encryption off, among `keys`, with
    /// `pinned` as the key last used; returns also the pin afterwards.
    private func lookUpLocally(_ keys: [KeyInfo], pinned: String? = nil, replacement: String? = nil) async throws
        -> (status: RecipientKeyStatus?, key: String?, pin: String?) {
        let address = "bob@mgp146.invalid"
        let suite = "HandlerIsolationTests.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = CorrespondentStore(defaults: defaults)
        if let pinned { store.pin(fingerprint: pinned, for: address) }
        if let replacement { defaults.set([address: replacement], forKey: CorrespondentStore.Name.replacements) }

        let handler = ComposeSessionHandler()
        handler.correspondents = store
        handler.listPublicKeys = { keys }
        let session = makeFake(PlainRecipientSession.self)
        let state = ComposeStateStore.shared.register(session)
        defer { ComposeStateStore.shared.remove(session.sessionID) }
        _ = await handler.annotateAddressesForSession(session)
        return (state.recipientKeyStatus[address], state.recipientKeys[address]?.fingerprint,
                store.pinnedFingerprint(for: address))
    }

    private func bobsKey(_ fingerprint: String, revoked: Bool = false, canEncrypt: Bool = true,
                         verified: Bool = false) -> KeyInfo {
        let address = "bob@mgp146.invalid"
        return KeyInfo(fingerprint: fingerprint, keyID: fingerprint, email: address, name: "Bob",
                       trustLevel: .unknown, validity: .unknown, hasSecretKey: false, expiresAt: nil,
                       createdAt: nil, isRevoked: revoked, emails: [address],
                       addressValidity: verified ? [address: .full] : [:], canEncrypt: canEncrypt)
    }

    /// A key without a usable encryption subkey, or disabled in gpg, was shown
    /// as available and pinned while encryption was off (MGP-174).
    func testLocalKeyThatCannotEncryptIsNotUsed() async throws {
        let signOnly = bobsKey("SIGNONLY", canEncrypt: false)
        let alone = try await lookUpLocally([signOnly])
        XCTAssertEqual(alone.status, .notFound)
        XCTAssertNil(alone.key)
        XCTAssertNil(alone.pin)

        let both = try await lookUpLocally([signOnly, bobsKey("ENCRYPTS")])
        XCTAssertEqual(both.status, .found)
        XCTAssertEqual(both.key, "ENCRYPTS")
        XCTAssertEqual(both.pin, "ENCRYPTS")
    }

    /// A revoked pinned key showed as no key while encryption was off (MGP-174).
    /// gpg can report a revoked key without the capability to encrypt.
    func testRevokedPinnedLocalKeyIsNamed() async throws {
        let revoked = bobsKey("REVOKED", revoked: true, canEncrypt: false)
        let signOnly = bobsKey("SIGNONLY", canEncrypt: false)
        let named = try await lookUpLocally([signOnly, revoked], pinned: "REVOKED")
        XCTAssertEqual(named.status, .keyRevoked)
        XCTAssertEqual(named.key, "REVOKED")
        XCTAssertEqual(named.pin, "REVOKED")

        let neverUsed = try await lookUpLocally([revoked])
        XCTAssertEqual(neverUsed.status, .notFound)
    }

    func testReplacementWinsOverRevokedPinnedLocalKey() async throws {
        let revoked = bobsKey("REVOKED", revoked: true, canEncrypt: false)
        let changed = try await lookUpLocally([revoked, bobsKey("NEW")], pinned: "REVOKED")
        XCTAssertEqual(changed.status, .keyChanged)
        XCTAssertEqual(changed.key, "NEW")
        XCTAssertEqual(changed.pin, "REVOKED")

        let verified = try await lookUpLocally([revoked, bobsKey("NEW", verified: true)], pinned: "REVOKED")
        XCTAssertEqual(verified.status, .found)
        XCTAssertEqual(verified.pin, "NEW")
    }

    /// The panel showed the pinned key as good while encryption was off, though
    /// the mail domain publishes another one (MGP-227).
    func testKeyTheMailDomainPublishesWinsOverThePinnedLocalKey() async throws {
        let keys = [bobsKey("PINNED"), bobsKey("NEW")]
        let changed = try await lookUpLocally(keys, pinned: "PINNED", replacement: "NEW")
        XCTAssertEqual(changed.status, .keyChanged)
        XCTAssertEqual(changed.key, "NEW")
        XCTAssertEqual(changed.pin, "PINNED")

        let deleted = try await lookUpLocally([keys[0]], pinned: "PINNED", replacement: "NEW")
        XCTAssertEqual(deleted.status, .found)
        XCTAssertEqual(deleted.key, "PINNED")
    }

    func testMessageSecurityHandlerAnswers() {
        // A known answer keeps getEncodingStatus from pinging the helper.
        HostAppReachability.shared.availability = .available
        let statusGiven = expectation(description: "encoding status given")
        let encoded = expectation(description: "encode answered")
        onXPCQueue {
            let handler: any MEMessageEncoder & MEMessageDecoder = MessageSecurityHandler()
            let message = makeFake(FakeMessage.self)
            let context = makeFake(FakeContext.self)

            handler.getEncodingStatus(for: message, composeContext: context) { _ in statusGiven.fulfill() }
            handler.encode(message, composeContext: context) { result in
                XCTAssertNotNil(result.encryptionError, "a message without data can't be encrypted")
                encoded.fulfill()
            }
            XCTAssertNil(handler.decodedMessage(forMessageData: Data("Subject: plain\r\n\r\nHello".utf8)))
        }
        wait(for: [statusGiven, encoded], timeout: 10)
    }

    /// Mail's buttons are off with the reason the compose panel shows, and come
    /// back once GnuPG is installed, without a restart (MGP-185).
    func testEncodingStatusFollowsGnuPG() async throws {
        let host = PingHost()
        defer { host.listener.invalidate() }
        let service = GPGService(connection: GPGServiceConnection {
            NSXPCConnection(listenerEndpoint: host.listener.endpoint)
        })
        let handler = MessageSecurityHandler(helper: .init(ping: { _ = try await service.ping() }))
        HostAppReachability.shared.availability = nil
        defer { HostAppReachability.shared.availability = .available }

        func status() async -> (canSign: Bool, canEncrypt: Bool, reason: String?) {
            await withCheckedContinuation { continuation in
                handler.getEncodingStatus(for: makeFake(FakeMessage.self), composeContext: makeFake(FakeContext.self)) {
                    continuation.resume(returning: ($0.canSign, $0.canEncrypt, $0.securityError?.localizedDescription))
                }
            }
        }

        let missing = await status()
        XCTAssertFalse(missing.canSign)
        XCTAssertFalse(missing.canEncrypt)
        XCTAssertEqual(missing.reason, GPGXPCError.gpgNotFoundMessage)

        host.isGPGInstalled = true
        let installed = await status()
        XCTAssertTrue(installed.canSign)
        XCTAssertTrue(installed.canEncrypt)
        XCTAssertNil(installed.reason)
    }

    /// Mail doesn't report every closed window, and its status request names no
    /// window: the policy goes by the recipients, however many sessions are
    /// registered (MGP-105).
    func testOfferPolicyWithSeveralSessions() {
        let sessions = [makeFake(FakeSession.self), makeFake(OtherSession.self)]
        sessions.forEach { ComposeStateStore.shared.register($0) }
        defer { sessions.forEach { ComposeStateStore.shared.remove($0.sessionID) } }
        ComposeStateStore.shared.recordLookups(status: ["first@mgp105.invalid": .notFound], keys: [:])
        ComposeStateStore.shared.recordLookups(status: ["second@mgp105.invalid": .notFound], keys: [:])

        let nothing = OutgoingMessage.Offer(canSign: false, canEncrypt: false)
        XCTAssertEqual(MessageSecurityHandler.offer(to: ["first@mgp105.invalid"]), nothing)
        XCTAssertEqual(MessageSecurityHandler.offer(to: ["second@mgp105.invalid"]), nothing)
        XCTAssertEqual(MessageSecurityHandler.offer(to: ["first@mgp105.invalid", "unseen@mgp105.invalid"]), .both)

        ComposeStateStore.shared.recordLookups(status: ["first@mgp105.invalid": .loading], keys: [:])
        XCTAssertEqual(MessageSecurityHandler.offer(to: ["first@mgp105.invalid"]), nothing,
                       "looking up an address again must not offer PGP meanwhile")
    }

    /// Mail doesn't report every closed window, so results are limited by number.
    /// The ones looked up longest ago go first (MGP-116).
    func testOldLookupsAreDropped() {
        let store = ComposeStateStore()
        func record(_ email: String, _ status: RecipientKeyStatus) {
            store.recordLookups(status: [email: status], keys: [:])
        }
        let past = (0..<ComposeStateStore.lookupLimit * 2).map { "past\($0)@mgp116.invalid" }
        record("open@mgp116.invalid", .notFound)
        record("closed@mgp116.invalid", .notFound)
        past.prefix(ComposeStateStore.lookupLimit - 2).forEach { record($0, .notFound) }
        record("open@mgp116.invalid", .keyRevoked)
        past.suffix(ComposeStateStore.lookupLimit / 2).forEach { record($0, .notFound) }
        record("open@mgp116.invalid", .loading)

        let current = ["open@mgp116.invalid", "closed@mgp116.invalid", past[past.count - 1]]
        XCTAssertEqual(store.lookups(for: current).status,
                       [current[0]: .keyRevoked, current[2]: .notFound],
                       "an address looked up again counts as new")
        XCTAssertEqual(store.lookups(for: past + current).status.count, ComposeStateStore.lookupLimit)
    }

    /// Mail gets the reason as text and as the message's error, not the
    /// ciphertext; a mail with readable text around a block is left to Mail.
    func testUndecryptedMessageGivesMailTheReason() throws {
        let armor = "-----BEGIN PGP MESSAGE-----\r\n\r\nhQEMA1234\r\n-----END PGP MESSAGE-----\r\n"
        let encrypted = Data("Subject: Hi\r\n\r\n\(armor)".utf8)
        let decoded = try XCTUnwrap(MessageSecurityHandler.undecrypted(encrypted, reason: "No key."))
        let shown = try XCTUnwrap(decoded.rawData.flatMap { String(data: $0, encoding: .utf8) })
        XCTAssertTrue(shown.contains("No key."), shown)
        XCTAssertFalse(shown.contains("PGP MESSAGE"), shown)
        XCTAssertEqual(decoded.securityInformation.encryptionError?.localizedDescription, "No key.")
        XCTAssertFalse(decoded.securityInformation.isEncrypted)

        XCTAssertNil(MessageSecurityHandler.undecrypted(
            Data("Subject: Hi\r\n\r\nLook at this:\r\n\(armor)".utf8), reason: "No key."))

        // HTML-only mail showed the raw block without a reason (MGP-171).
        let html = "Subject: Hi\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\n"
        let mail = { (text: String) in Data(html.utf8) + Data("\(text)<pre>\(armor)</pre>".utf8).base64EncodedData() }
        let reason = MessageSecurityHandler.undecrypted(mail(""), reason: "No key.")?.rawData
            .flatMap { String(data: $0, encoding: .utf8) } ?? ""
        XCTAssertTrue(reason.contains("No key."), reason)
        XCTAssertFalse(reason.contains("text/html"), reason)
        XCTAssertNil(MessageSecurityHandler.undecrypted(mail("<p>Look at this:</p>"), reason: "No key."))
    }

    /// Mail that is encrypted but not in the form of RFC 3156 showed its raw
    /// parts without a reason (MGP-177).
    func testUndecryptedMultipartGivesMailTheReason() throws {
        let armor = "-----BEGIN PGP MESSAGE-----\r\n\r\nhQEMA1234\r\n-----END PGP MESSAGE-----\r\n"
        let mail = { (type: String, parts: [String]) in
            Data(("Subject: Hi\r\nContent-Type: multipart/\(type); boundary=\"b\"\r\n\r\n"
                + parts.map { "--b\r\n\($0)\r\n" }.joined() + "--b--\r\n").utf8)
        }
        let exchange = ["Content-Type: application/pgp-encrypted\r\n\r\nVersion: 1",
                        "Content-Type: application/octet-stream; name=\"encrypted.asc\"\r\n\r\n\(armor)"]
        let empty = "Content-Type: text/plain\r\n\r\n"
        let messages = [
            "Exchange": mail("mixed", exchange),
            "Exchange, empty text": mail("mixed", [empty] + exchange),
            "text and HTML": mail("alternative", ["Content-Type: text/plain\r\n\r\n\(armor)",
                                                  "Content-Type: text/html\r\n\r\n<pre>\(armor)</pre>"])
        ]
        for (name, message) in messages {
            XCTAssertTrue(RawMessage.pgpContent(of: message).isEncrypted, name)
            let decoded = try XCTUnwrap(MessageSecurityHandler.undecrypted(message, reason: "No key."), name)
            let shown = try XCTUnwrap(decoded.rawData.flatMap { String(data: $0, encoding: .utf8) }, name)
            XCTAssertTrue(shown.contains("No key."), shown)
            XCTAssertFalse(shown.contains("PGP MESSAGE") || shown.contains("multipart/"), shown)
        }
        XCTAssertNil(MessageSecurityHandler.undecrypted(
            mail("mixed", exchange + ["Content-Type: text/plain\r\n\r\nList footer"]), reason: "No key."))
    }

    /// The header is built when the window opens; the setting at send time
    /// decides whether it goes out (MGP-106).
    func testAutocryptHeaderIsLeftOutOnceTurnedOff() throws {
        let session = makeFake(AutocryptSession.self)
        let state = ComposeStateStore.shared.register(session)
        defer { ComposeStateStore.shared.remove(session.sessionID) }
        let header = try XCTUnwrap(AutocryptHeader.value(for: "me@example.com", keyData: Data([0x99, 0x01])))
        state.autocryptHeader = header

        let handler = ComposeSessionHandler()
        handler.isAutocryptEnabled = { true }
        XCTAssertEqual(handler.additionalHeaders(for: session)["Autocrypt"], [header])
        handler.isAutocryptEnabled = { false }
        let turnedOff = handler.additionalHeaders(for: session)
        XCTAssertNil(turnedOff["Autocrypt"])
        XCTAssertEqual(turnedOff["X-MailGPG-SessionID"], [session.sessionID.uuidString])
    }

    /// Mail's security header shows the label as "Signed (<label>)". It is the
    /// short key ID for a mail read through gpg, which reports 16 characters,
    /// and for a Sent copy, which takes the signer from the key list (MGP-98).
    func testSignatureLabelIsTheShortKeyID() throws {
        let fingerprint = "AABBCCDD112233441122334411223344AABBCCDD"
        let signer = Signer(email: "alice@example.com", fingerprint: fingerprint,
                            trustLevel: .full)
        for status in [SecurityStatus.signed(signers: [signer]), .encrypted(signers: [signer])] {
            let decoded = try XCTUnwrap(MessageSecurityHandler.makeDecodedMessage(data: Data(), status: status))
            XCTAssertEqual(decoded.securityInformation.signers.map(\.label), ["AABBCCDD"], "\(status)")
        }
    }

    /// Mail hands the signers back when the reader opens the details. They carry
    /// the whole status, so the sheet shows the full fingerprint, the trust and
    /// the encryption, none of which the short label holds (MGP-98).
    @MainActor
    func testSignersOpenTheDetailsOfTheirMessage() throws {
        let signer = Signer(email: "alice@example.com", fingerprint: "AABBCCDD112233441122334411223344AABBCCDD",
                            trustLevel: .full)
        for status in [SecurityStatus.signed(signers: [signer]), .encrypted(signers: [signer])] {
            let decoded = try XCTUnwrap(MessageSecurityHandler.makeDecodedMessage(data: Data(), status: status))
            let controller = MessageSecurityHandler.shared.extensionViewController(
                signers: decoded.securityInformation.signers)
            XCTAssertEqual((controller as? SecurityDetailViewController)?.status, status)
        }
    }

    /// Signers without a status leave only the label, a key ID.
    @MainActor
    func testLabelIsNotShownAsAFingerprint() throws {
        let signer = MEMessageSigner(emailAddresses: [MEEmailAddress(rawString: "alice@example.com")],
                                     signatureLabel: "AABBCCDD", context: nil)
        let controller = MessageSecurityHandler.shared.extensionViewController(signers: [signer])
        guard case .signed(let signers) = (controller as? SecurityDetailViewController)?.status else {
            return XCTFail("Expected .signed")
        }
        XCTAssertEqual(signers.map(\.keyID), ["AABBCCDD"])
        XCTAssertEqual(signers.map(\.fullFingerprint), [nil])
    }
}

// OwnerTrustTests.swift
// MailGPGExtensionTests

import XCTest

/// The host calls the Owner Trust picker makes, under the selectors `GPGXPCProtocol` uses.
@objc private protocol TrustHostProtocol {
    func setTrust(fingerprint: String, level: String, reply: @escaping (Error?) -> Void)
    func listPublicKeys(reply: @escaping (Data?, Error?) -> Void)
}

/// Stands in for the helper and gpg's trust database over a real, in-process XPC connection.
private nonisolated final class TrustHost: NSObject, NSXPCListenerDelegate, TrustHostProtocol, @unchecked Sendable {
    let listener = NSXPCListener.anonymous()
    private let failing: Set<TrustLevel>
    private let setsDespiteError: Bool
    private let lock = NSLock()
    private var requests: [TrustLevel] = []
    private var trust = TrustLevel.unknown

    init(failing: Set<TrustLevel> = [], setsDespiteError: Bool = false) {
        self.failing = failing
        self.setsDespiteError = setsDespiteError
        super.init()
        listener.delegate = self
        listener.resume()
    }

    /// Every level the page asked to save, in order.
    var saves: [TrustLevel] { lock.withLock { requests } }
    var key: KeyInfo {
        KeyInfo(fingerprint: "AAAA", keyID: "AAAA", email: "carol@example.net", name: "Carol",
                trustLevel: lock.withLock { trust }, validity: .unknown, hasSecretKey: false,
                expiresAt: nil, createdAt: nil, isRevoked: false)
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.exportedInterface = NSXPCInterface(with: TrustHostProtocol.self)
        connection.exportedObject = self
        connection.resume()
        return true
    }

    /// Answers late, so that a second choice can come first.
    func setTrust(fingerprint: String, level: String, reply: @escaping (Error?) -> Void) {
        let level = TrustLevel(rawValue: level)!
        lock.withLock { requests.append(level) }
        Thread.sleep(forTimeInterval: 0.2)
        let fails = failing.contains(level)
        if !fails || setsDespiteError { lock.withLock { trust = level } }
        reply(fails ? GPGXPCError.make(.gpgFailed) : nil)
    }

    func listPublicKeys(reply: @escaping (Data?, Error?) -> Void) {
        reply(try? xpcEncode([key]), nil)
    }
}

/// Saving the Owner Trust picker of the key page in Manage Keys (MGP-183).
@MainActor
final class OwnerTrustTests: XCTestCase {

    private func ownerTrust(_ host: TrustHost) -> OwnerTrust {
        addTeardownBlock { host.listener.invalidate() }
        return OwnerTrust(key: host.key, service: GPGService(connection: GPGServiceConnection {
            NSXPCConnection(listenerEndpoint: host.listener.endpoint)
        }))
    }

    /// Chooses `level` and returns whether it was saved.
    private func choose(_ level: TrustLevel, in trust: OwnerTrust) async -> Bool {
        trust.shown = level
        do { try await trust.save() } catch { return false }
        return true
    }

    /// Chooses `second` while `first` is being saved, and returns whether the last choice was saved.
    private func choose(_ first: TrustLevel, then second: TrustLevel, in trust: OwnerTrust,
                        _ host: TrustHost) async throws -> Bool {
        let isSaved = Task { await choose(first, in: trust) }
        for _ in 0..<100 where host.saves.isEmpty { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertTrue(trust.isSaving)
        _ = await choose(second, in: trust)
        return await isSaved.value
    }

    func testAChoiceIsSaved() async {
        let host = TrustHost()
        let trust = ownerTrust(host)
        let isSaved = await choose(.full, in: trust)
        XCTAssertTrue(isSaved)
        XCTAssertEqual(trust.shown, .full)
        XCTAssertEqual(host.key.trustLevel, .full)
        XCTAssertFalse(trust.isSaving)
    }

    func testAFailedSaveShowsWhatGPGHasAndCanBeRetried() async {
        let host = TrustHost(failing: [.full])
        let trust = ownerTrust(host)
        for attempt in 1...2 {
            let isSaved = await choose(.full, in: trust)
            XCTAssertFalse(isSaved)
            XCTAssertEqual(trust.shown, .unknown)
            XCTAssertEqual(host.saves.count, attempt, "Going back must not save, choosing again must")
        }
    }

    func testWithoutAHelperTheOldValueIsShown() async {
        let host = TrustHost()
        let trust = ownerTrust(host)
        host.listener.invalidate()
        let isSaved = await choose(.full, in: trust)
        XCTAssertFalse(isSaved)
        XCTAssertEqual(trust.shown, .unknown)
    }

    func testAValueSetDespiteTheErrorIsShown() async {
        let host = TrustHost(failing: [.full], setsDespiteError: true)
        let trust = ownerTrust(host)
        let isSaved = await choose(.full, in: trust)
        XCTAssertFalse(isSaved)
        XCTAssertEqual(trust.shown, .full)
    }

    func testTwoQuickChoicesEndWithWhatGPGHas() async throws {
        for (failing, isLastSaved) in [([], true), ([.marginal], true), ([.full], false),
                                       ([.marginal, .full], false)] as [(Set<TrustLevel>, Bool)] {
            let host = TrustHost(failing: failing)
            let trust = ownerTrust(host)
            let isSaved = try await choose(.marginal, then: .full, in: trust, host)
            XCTAssertEqual(isSaved, isLastSaved, "\(failing)")
            XCTAssertEqual(trust.shown, host.key.trustLevel, "\(failing)")
            XCTAssertEqual(host.saves, [.marginal, .full], "\(failing)")
        }
    }

    func testGoingBackWhileSavingEndsWithTheOldValue() async throws {
        let host = TrustHost()
        let trust = ownerTrust(host)
        let isSaved = try await choose(.full, then: .unknown, in: trust, host)
        XCTAssertTrue(isSaved)
        XCTAssertEqual(trust.shown, .unknown)
        XCTAssertEqual(host.key.trustLevel, .unknown)
    }
}

// SigningStatusTests.swift
// MailGPGExtensionTests

import AppKit
import XCTest

/// What the compose panel says about signing (MGP-125).
final class SigningStatusTests: XCTestCase {

    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func key(_ email: String, emails: [String]? = nil, expired: Bool = false,
                     revoked: Bool = false, signing: KeyInfo.Signing = .available) -> KeyInfo {
        KeyInfo(fingerprint: email, keyID: "11223344", email: email, name: "Me",
                trustLevel: .ultimate, validity: .ultimate, hasSecretKey: true,
                expiresAt: expired ? now.addingTimeInterval(-1) : nil, createdAt: nil,
                // What the helper reports for a key whose user IDs gpg marks expired or revoked.
                isRevoked: revoked, emails: emails ?? (expired || revoked ? [] : [email.lowercased()]), signing: signing)
    }

    private func status(_ keys: [KeyInfo], sender: String = "me@example.com") -> SigningStatus {
        SigningStatus(sender: sender, secretKeys: keys, at: now)
    }

    func testAvailableWithAUsableKeyForTheAddress() {
        XCTAssertEqual(status([key("me@example.com")]), .available)
        XCTAssertEqual(status([key("other@example.com", emails: ["other@example.com", "me@example.com"])]), .available)
        XCTAssertEqual(status([key("me@example.com", expired: true), key("me@example.com")]), .available)
    }

    func testUnavailableSaysWhy() {
        let none = SigningStatus.unavailable("No usable secret key for me@example.com.")
        XCTAssertEqual(status([]), none)
        XCTAssertEqual(status([key("other@example.com")]), none)
        // Only its user IDs are revoked, the key is not.
        XCTAssertEqual(status([key("me@example.com", emails: [])]), none)
        let expired = SigningStatus.unavailable("Your key for me@example.com has expired.")
        XCTAssertEqual(status([key("Me@example.com", expired: true)]), expired)
        XCTAssertEqual(status([key("me@example.com", revoked: true), key("me@example.com", expired: true)]), expired)
        XCTAssertEqual(status([key("me@example.com", revoked: true)]),
                       .unavailable("Your key for me@example.com was revoked."))
        XCTAssertEqual(status([key("me@example.com")], sender: ""),
                       .unavailable("The message has no From address."))
    }

    /// MGP-139: the panel said "Signing available" and the send then failed.
    func testKeyThatCannotSignSaysWhy() {
        let expired = key("me@example.com", signing: .expired)
        let missing = key("me@example.com", signing: .missing)
        let expiredReason = SigningStatus.unavailable("The signing subkey of your key for me@example.com has expired.")
        XCTAssertEqual(status([expired]), expiredReason)
        XCTAssertEqual(status([missing]),
                       .unavailable("Your key for me@example.com has no signing subkey usable on this Mac."))
        XCTAssertEqual(status([missing, key("me@example.com", expired: true), expired]), expiredReason)
        XCTAssertEqual(status([expired, key("me@example.com")]), .available)
        XCTAssertEqual(status([key("other@example.com", signing: .expired)]),
                       .unavailable("No usable secret key for me@example.com."))
    }

    @MainActor
    func testFromAddressIsReadOnceTheKeysAreKnown() async {
        var sender = "me@example.com"
        let keys = [key("me@example.com")]
        let switched = await SigningStatus.load(sender: { sender }, secretKeys: {
            sender = "work@example.com"
            return keys
        })
        XCTAssertEqual(switched, .unavailable("No usable secret key for work@example.com."))
        let failed = await SigningStatus.load(sender: { sender }, secretKeys: {
            throw GPGXPCError.make(.gpgFailed)
        })
        XCTAssertEqual(failed, .unavailable("Your secret keys could not be read."))
        let explained = await SigningStatus.load(sender: { sender }, secretKeys: {
            throw GPGXPCError.make(.gpgFailed, message: "GnuPG rejects its configuration.")
        })
        XCTAssertEqual(explained, .unavailable("GnuPG rejects its configuration."))
    }

    // MARK: - The panel itself

    /// Opens the panel, waits until `isDone` holds for its status, and closes it.
    @MainActor
    private func open(_ panel: ComposeSessionViewController, state: ComposeSessionState,
                      until isDone: (SigningStatus) -> Bool) async throws -> SigningStatus {
        let window = NSWindow(contentViewController: panel)
        window.isReleasedWhenClosed = false
        window.orderFrontRegardless()
        defer {
            window.contentViewController = nil
            window.close()
        }
        for _ in 0..<100 where !isDone(state.signing) { try await Task.sleep(for: .milliseconds(20)) }
        return state.signing
    }

    @MainActor
    func testPanelClaimsNeitherUntilTheKeysAreKnown() async throws {
        let state = ComposeSessionState()
        state.signing = .available
        var asked = false
        let panel = ComposeSessionViewController(
            state: state, sender: { "me@example.com" },
            helper: .init(ping: {}, secretKeys: {
                asked = true
                try await Task.sleep(for: .seconds(60))
                return []
            }))
        let shown = try await open(panel, state: state) { _ in asked }
        XCTAssertTrue(asked)
        XCTAssertEqual(shown, .checking)
    }

    @MainActor
    func testPanelSaysTheHelperIsNotRunning() async throws {
        let state = ComposeSessionState()
        let panel = ComposeSessionViewController(
            state: state, sender: { "me@example.com" },
            helper: .init(ping: { throw GPGXPCError.make(.hostAppNotRunning) }))
        let shown = try await open(panel, state: state) { $0 != .checking }
        XCTAssertEqual(shown, .unavailable("The MailGPG helper is not running."))
    }

    /// The helper runs, so opening MailGPG.app would change nothing (MGP-185).
    @MainActor
    func testPanelSaysGnuPGIsMissing() async throws {
        let state = ComposeSessionState()
        let panel = ComposeSessionViewController(
            state: state, sender: { "me@example.com" },
            helper: .init(ping: { throw GPGXPCError.make(.gpgNotFound) }))
        let shown = try await open(panel, state: state) { $0 != .checking }
        XCTAssertEqual(shown, .unavailable("GnuPG was not found. Install it with \"brew install gnupg\"."))
    }

    /// Whether Mail asks for a new controller or shows the old one again.
    @MainActor
    func testReopenedPanelFollowsTheFromAddress() async throws {
        var sender = ""
        let keys = [key("me@example.com")]
        let state = ComposeSessionState()
        func makePanel() -> ComposeSessionViewController {
            ComposeSessionViewController(state: state, sender: { sender },
                                         helper: .init(ping: {}, secretKeys: { keys }))
        }
        let kept = makePanel()
        let noKey = SigningStatus.unavailable("No usable secret key for work@example.com.")
        for reopened in [{ kept }, makePanel] {
            for (address, expected) in [("me@example.com", SigningStatus.available),
                                        ("work@example.com", noKey), ("me@example.com", .available)] {
                sender = address
                let shown = try await open(reopened(), state: state) { $0 == expected }
                XCTAssertEqual(shown, expected, address)
            }
        }
    }
}

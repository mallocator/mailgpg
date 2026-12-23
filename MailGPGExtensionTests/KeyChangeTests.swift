// KeyChangeTests.swift
// MailGPGExtensionTests

import MailKit
import XCTest

/// The host calls that change keys, under the selectors `GPGXPCProtocol` uses.
@objc private protocol KeyHostProtocol {
    func lookupKey(email: String, reply: @escaping (Data?, Bool, Error?) -> Void)
    func fetchKey(keyID: String, reply: @escaping (Data?, Error?) -> Void)
    func importKey(keyData: Data, fingerprint: String, reply: @escaping (Data?, Error?) -> Void)
    func importAutocryptKey(keyData: Data, addr: String, reply: @escaping (Data?, Bool, Error?) -> Void)
    func deleteKey(fingerprint: String, reply: @escaping (Error?) -> Void)
    func setTrust(fingerprint: String, level: String, reply: @escaping (Error?) -> Void)
    func lsignKey(fingerprint: String, reply: @escaping (Error?) -> Void)
}

/// Stands in for the helper over a real, in-process XPC connection.
private nonisolated final class KeyHost: NSObject, NSXPCListenerDelegate, KeyHostProtocol, @unchecked Sendable {
    enum Answer { case changed, unchanged, failed }

    let listener = NSXPCListener.anonymous()
    private let answer: Answer
    private let key: Data

    init(_ answer: Answer) throws {
        self.answer = answer
        key = try xpcEncode(KeyInfo(
            fingerprint: "AAAA", keyID: "AAAA", email: "carol@example.net", name: "Carol", trustLevel: .unknown,
            validity: .unknown, hasSecretKey: false, expiresAt: nil, createdAt: nil, isRevoked: false))
        super.init()
        listener.delegate = self
        listener.resume()
    }

    private var error: Error? { answer == .failed ? GPGXPCError.make(.gpgFailed) : nil }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.exportedInterface = NSXPCInterface(with: KeyHostProtocol.self)
        connection.exportedObject = self
        connection.resume()
        return true
    }

    /// A search can import a key and still find none to use.
    func lookupKey(email: String, reply: @escaping (Data?, Bool, Error?) -> Void) {
        reply(answer == .unchanged ? key : nil, answer == .changed, error)
    }

    func fetchKey(keyID: String, reply: @escaping (Data?, Error?) -> Void) {
        reply(answer == .changed ? key : nil, error)
    }

    func importKey(keyData: Data, fingerprint: String, reply: @escaping (Data?, Error?) -> Void) {
        reply(answer == .failed ? nil : key, error)
    }

    func importAutocryptKey(keyData: Data, addr: String, reply: @escaping (Data?, Bool, Error?) -> Void) {
        reply(answer == .failed ? nil : key, answer == .changed, error)
    }

    func deleteKey(fingerprint: String, reply: @escaping (Error?) -> Void) { reply(error) }
    func setTrust(fingerprint: String, level: String, reply: @escaping (Error?) -> Void) { reply(error) }
    func lsignKey(fingerprint: String, reply: @escaping (Error?) -> Void) { reply(error) }
}

/// Decoded messages hold what the keys at that time said about a signature, so
/// a key change makes the next look at a message check it afresh (MGP-128).
final class KeyChangeTests: XCTestCase {

    private typealias Change = @Sendable (GPGService) async throws -> Void

    private static let fetch: Change = { _ = try await $0.fetchKey(keyID: "AAAA") }
    private static let autocrypt: Change = { _ = try await $0.importAutocryptKey(Data([1]), addr: "carol@example.net") }
    private static let lookup: Change = { _ = try await $0.lookupKey(email: "carol@example.net") }
    private static let changes: [(name: String, run: Change)] = [
        ("fetch", fetch),
        ("autocrypt", autocrypt),
        ("lookup", lookup),
        ("import", { _ = try await $0.importKey(Data([1]), fingerprint: "AAAA") }),
        ("verify", { try await $0.lsignKey(fingerprint: "AAAA") }),
        ("trust", { try await $0.setTrust(fingerprint: "AAAA", level: .full) }),
        ("delete", { try await $0.deleteKey(fingerprint: "AAAA") })
    ]

    /// Whether the message Mail decoded before `change` is decoded again after it.
    private func isCheckedAfresh(after change: Change, answered answer: KeyHost.Answer) async throws -> Bool {
        let host = try KeyHost(answer)
        defer { host.listener.invalidate() }
        let service = GPGService(connection: GPGServiceConnection {
            NSXPCConnection(listenerEndpoint: host.listener.endpoint)
        })
        let cache = MessageSecurityHandler.shared.decodeCache
        let message = UUID().uuidString
        cache.store(try XCTUnwrap(MessageSecurityHandler.makeDecodedMessage(
            data: Data(), status: .keyNotFound(keyID: "AAAA"))), for: message)

        do {
            try await change(service)
            XCTAssertNotEqual(answer, .failed)
        } catch {
            XCTAssertEqual(answer, .failed, "\(error)")
        }
        return cache.value(for: message) == nil
    }

    func testMessagesAreCheckedAfreshAfterAKeyChange() async throws {
        for change in Self.changes {
            let isAfresh = try await isCheckedAfresh(after: change.run, answered: .changed)
            XCTAssertTrue(isAfresh, change.name)
        }
    }

    func testAFailedChangeClearsNothing() async throws {
        for change in Self.changes {
            let isAfresh = try await isCheckedAfresh(after: change.run, answered: .failed)
            XCTAssertFalse(isAfresh, change.name)
        }
    }

    /// Mail from someone whose key is here already brings it again every time,
    /// and most recipient lookups find the key in the keyring.
    func testAnImportThatChangesNothingClearsNothing() async throws {
        for change in [Self.fetch, Self.autocrypt, Self.lookup] {
            let isAfresh = try await isCheckedAfresh(after: change, answered: .unchanged)
            XCTAssertFalse(isAfresh)
        }
    }
}

// XPCIsolationTests.swift
// MailGPGTests

import XCTest
@testable import MailGPG

/// Serves the real `GPGServiceImpl` on an in-process listener, without the gate.
private nonisolated final class ServiceHost: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
    let listener = NSXPCListener.anonymous()
    private let service: GPGServiceImpl

    init(service: GPGServiceImpl = GPGServiceImpl()) {
        self.service = service
        super.init()
        listener.delegate = self
        listener.resume()
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.exportedInterface = NSXPCInterface(with: GPGXPCProtocol.self)
        connection.exportedObject = service
        connection.resume()
        return true
    }
}

final class XPCIsolationTests: XCTestCase {

    /// XPC runs the service's methods on its own queue, never the main thread.
    /// In Swift 6 a main-actor method checks its thread at runtime, so a
    /// service that became main-actor would crash the helper here (MGP-52).
    func testServiceAnswersOnXPCQueue() throws {
        let host = ServiceHost()
        defer { host.listener.invalidate() }
        let connection = NSXPCConnection(listenerEndpoint: host.listener.endpoint)
        connection.remoteObjectInterface = NSXPCInterface(with: GPGXPCProtocol.self)
        connection.resume()
        defer { connection.invalidate() }

        let answered = expectation(description: "ping answered")
        let proxy = connection.remoteObjectProxyWithErrorHandler { error in
            XCTFail("XPC call failed: \(error)")
            answered.fulfill()
        }
        // A missing gpg answers with an error, which still proves the call ran.
        try XCTUnwrap(proxy as? GPGXPCProtocol).ping { _, _ in answered.fulfill() }
        wait(for: [answered], timeout: 10)
    }

    /// Mail waits for a decrypt, so a keyserver that never answers must not hold it up (MGP-206).
    func testDecryptAnswersWhileAKeyLookupHangs() throws {
        let homedir = try TempGPGHomedir()
        let keyserver = try LocalKeyserver(silent: true)
        let service = GPGServiceImpl(gnupgHome: homedir.path, pinnedKeys: [:], keyservers: [],
                                     mailDomainLookup: ["--keyserver", keyserver.url,
                                                        "--auto-key-locate", "clear,nodefault,keyserver"])
        var encrypted: Data?
        service.encrypt(data: Data("Subject: Hi\n\nHello".utf8), recipientFingerprints: [homedir.fingerprint],
                        hiddenRecipientFingerprints: []) { data, _ in encrypted = data }
        let message = try XCTUnwrap(encrypted)

        let host = ServiceHost(service: service)
        defer { host.listener.invalidate() }
        let connection = NSXPCConnection(listenerEndpoint: host.listener.endpoint)
        connection.remoteObjectInterface = NSXPCInterface(with: GPGXPCProtocol.self)
        connection.resume()
        defer { connection.invalidate() }
        let proxy = try XCTUnwrap(connection.remoteObjectProxy as? GPGXPCProtocol)

        let lookedUp = expectation(description: "lookup answered")
        proxy.lookupKey(email: "nobody@example.invalid") { data, _, error in
            XCTAssertNil(data)
            XCTAssertNil(error)
            lookedUp.fulfill()
        }
        let asked = expectation(for: NSPredicate { _, _ in keyserver.requests > 0 }, evaluatedWith: nil)
        wait(for: [asked], timeout: 10)

        let decrypted = expectation(description: "decrypt answered")
        proxy.decrypt(data: message) { data, _, error in
            XCTAssertNil(error)
            XCTAssertNotNil(data)
            decrypted.fulfill()
        }
        // The lookup runs until its 10 s for the one server are over.
        wait(for: [decrypted], timeout: 5)
        wait(for: [lookedUp], timeout: 15)
    }

    // MARK: - Open passphrase prompts (MGP-218)

    /// A keyring whose own key needs no passphrase, plus a key that does.
    private struct LockedKeyring {
        let homedir: TempGPGHomedir
        let lockedKey: String
        /// Encrypted to the key without a passphrase, and to the other one.
        let openMail, lockedMail: Data
        let signature: Data
        static let text = Data("Hello\r\n".utf8)

        init() throws {
            let homedir = try TempGPGHomedir()
            self.homedir = homedir
            func gpg(_ args: [String], input: Data? = nil) throws -> Data {
                let (out, stderr, code) = try homedir.run(["--batch", "--trust-model", "always"] + args, input: input)
                guard code == 0 else { throw GPGXPCError.make(.gpgFailed, message: stderr) }
                return out
            }
            lockedKey = try homedir.addProtectedKey()
            func mail(to key: String) throws -> Data {
                try Data("Subject: Hi\n\n".utf8)
                    + gpg(["--armor", "--encrypt", "--recipient", key], input: Self.text)
            }
            openMail = try mail(to: homedir.fingerprint)
            lockedMail = try mail(to: lockedKey)
            signature = try gpg(["--armor", "--detach-sign", "--local-user", homedir.fingerprint], input: Self.text)
            try homedir.usePinentry(answering: "D secret\\nOK", held: true)
        }
    }

    private func connect(to host: ServiceHost) throws -> (NSXPCConnection, GPGXPCProtocol) {
        let connection = NSXPCConnection(listenerEndpoint: host.listener.endpoint)
        connection.remoteObjectInterface = NSXPCInterface(with: GPGXPCProtocol.self)
        connection.resume()
        return (connection, try XCTUnwrap(connection.remoteObjectProxy as? GPGXPCProtocol))
    }

    /// Fulfilled once mail that needs no passphrase is decrypted.
    private func decrypts(_ keyring: LockedKeyring, over proxy: GPGXPCProtocol) -> XCTestExpectation {
        let decrypted = expectation(description: "other mail decrypted")
        proxy.decrypt(data: keyring.openMail) { data, _, error in
            XCTAssertNil(error)
            XCTAssertNotNil(data)
            decrypted.fulfill()
        }
        return decrypted
    }

    /// Fulfilled once a signed mail is checked.
    private func verifies(_ keyring: LockedKeyring, over proxy: GPGXPCProtocol) -> XCTestExpectation {
        let verified = expectation(description: "signed mail verified")
        proxy.verify(data: LockedKeyring.text, signature: keyring.signature) { status, error in
            XCTAssertNil(error)
            XCTAssertNotNil(status)
            verified.fulfill()
        }
        return verified
    }

    /// Runs `ask`, which must bring up a prompt and fulfil its expectation once
    /// answered. Other mail must open and be checked while the prompt is up.
    private func assertOtherMailAnswers(during ask: (GPGXPCProtocol, LockedKeyring, XCTestExpectation) -> Void) throws {
        let keyring = try LockedKeyring()
        let host = ServiceHost(service: GPGServiceImpl(gnupgHome: keyring.homedir.path))
        defer { host.listener.invalidate() }
        let (connection, proxy) = try connect(to: host)
        defer { connection.invalidate() }

        let answered = expectation(description: "the call with the prompt answered")
        ask(proxy, keyring, answered)
        let homedir = keyring.homedir
        wait(for: [expectation(for: NSPredicate { _, _ in homedir.prompts > 0 }, evaluatedWith: nil)], timeout: 10)

        wait(for: [decrypts(keyring, over: proxy), verifies(keyring, over: proxy)], timeout: 5)
        try homedir.releasePrompts()
        wait(for: [answered], timeout: 10)
        XCTAssertEqual(homedir.prompts, 1)
    }

    func testOtherMailAnswersWhileADecryptPrompts() throws {
        try assertOtherMailAnswers { proxy, keyring, answered in
            proxy.decrypt(data: keyring.lockedMail) { data, _, error in
                XCTAssertNil(error)
                XCTAssertNotNil(data)
                answered.fulfill()
            }
        }
    }

    func testOtherMailAnswersWhileSigningPrompts() throws {
        try assertOtherMailAnswers { proxy, keyring, answered in
            proxy.sign(data: Data("Subject: Hi\n\nHello".utf8), signerKeyID: keyring.lockedKey) { data, error in
                XCTAssertNil(error)
                XCTAssertNotNil(data)
                answered.fulfill()
            }
        }
    }

    func testOtherMailAnswersWhileVerifyingAKeyPrompts() throws {
        try assertOtherMailAnswers { proxy, keyring, answered in
            // The default key would sign without a prompt.
            try? Data("default-key \(keyring.lockedKey)\n".utf8)
                .write(to: URL(fileURLWithPath: keyring.homedir.path + "/gpg.conf"))
            proxy.lsignKey(fingerprint: keyring.homedir.fingerprint) { error in
                XCTAssertNil(error)
                answered.fulfill()
            }
        }
    }

    /// Several mails wait for a passphrase: other mail still opens. With more
    /// than may run at once, signatures are still checked. One answer opens them all.
    func testManyMailsWaitForAPassphrase() throws {
        let keyring = try LockedKeyring()
        let homedir = keyring.homedir
        let host = ServiceHost(service: GPGServiceImpl(gnupgHome: homedir.path))
        defer { host.listener.invalidate() }
        let (connection, proxy) = try connect(to: host)
        defer { connection.invalidate() }

        let opened = expectation(description: "every mail opened")
        opened.expectedFulfillmentCount = 30
        func open(_ count: Int) {
            for _ in 0..<count {
                proxy.decrypt(data: keyring.lockedMail) { data, _, error in
                    XCTAssertNil(error)
                    XCTAssertNotNil(data)
                    opened.fulfill()
                }
            }
        }
        open(4)
        wait(for: [expectation(for: NSPredicate { _, _ in homedir.prompts > 0 }, evaluatedWith: nil)], timeout: 10)
        wait(for: [decrypts(keyring, over: proxy), verifies(keyring, over: proxy)], timeout: 5)
        open(26)
        wait(for: [verifies(keyring, over: proxy)], timeout: 5)

        try homedir.releasePrompts()
        wait(for: [opened], timeout: 30)
        XCTAssertEqual(homedir.prompts, 1)
    }
}

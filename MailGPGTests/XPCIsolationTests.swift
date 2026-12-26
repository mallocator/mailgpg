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
}

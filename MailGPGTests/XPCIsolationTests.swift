// XPCIsolationTests.swift
// MailGPGTests

import XCTest
@testable import MailGPG

/// Serves the real `GPGServiceImpl` on an in-process listener, without the gate.
private nonisolated final class ServiceHost: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
    let listener = NSXPCListener.anonymous()

    override init() {
        super.init()
        listener.delegate = self
        listener.resume()
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.exportedInterface = NSXPCInterface(with: GPGXPCProtocol.self)
        connection.exportedObject = GPGServiceImpl()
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
}

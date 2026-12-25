// GPGServiceConnectionTests.swift
// MailGPGTests

import XCTest
@testable import MailGPG

/// The one host call these tests make, under the selector `GPGXPCProtocol` uses.
@objc protocol PingHostProtocol {
    func ping(reply: @escaping (_ gpgVersion: String?, Error?) -> Void)
}

/// Stands in for the host app over a real, in-process XPC connection. On the
/// first connection it drops the connection instead of replying, as a host app
/// that quits mid-call does, once `dropsAfter` pings are in flight on it. Holding
/// them until then keeps a ping from reaching a fresh host-side connection
/// (and getting "ok") after an earlier one already dropped it.
private nonisolated final class PingHost: NSObject, NSXPCListenerDelegate, PingHostProtocol, @unchecked Sendable {
    let listener = NSXPCListener.anonymous()
    private let lock = NSLock()
    private var dying: NSXPCConnection?
    private var dropsAfter: Int
    private var held: [(String?, Error?) -> Void] = []

    init(dropsAfter: Int = 0) {
        self.dropsAfter = dropsAfter
        super.init()
        listener.delegate = self
        listener.resume()
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.exportedInterface = NSXPCInterface(with: PingHostProtocol.self)
        connection.exportedObject = self
        lock.withLock {
            if dropsAfter > 0, dying == nil { dying = connection }
        }
        connection.resume()
        return true
    }

    func ping(reply: @escaping (String?, Error?) -> Void) {
        let current = NSXPCConnection.current()
        let drop: Bool? = lock.withLock {
            guard let current, current === dying else { return nil }
            held.append(reply)
            return held.count == dropsAfter
        }
        switch drop {
        case nil: reply("ok", nil)
        case true?: current?.invalidate()
        case false?: break
        }
    }
}

/// Every connection the client made, and every availability it reported.
private nonisolated final class Recorder: @unchecked Sendable {
    private let lock = NSLock()
    private var _connections: [NSXPCConnection] = []
    private var _reported: [Bool] = []

    var connections: [NSXPCConnection] { lock.withLock { _connections } }
    var reported: [Bool] { lock.withLock { _reported } }

    func add(_ connection: NSXPCConnection) { lock.withLock { _connections.append(connection) } }
    func report(_ available: Bool) { lock.withLock { _reported.append(available) } }
}

final class GPGServiceConnectionTests: XCTestCase {

    private var host: PingHost!
    private var recorder: Recorder!
    private var client: GPGServiceConnection!

    private func start(hostDropsAfter calls: Int = 0) {
        let host = PingHost(dropsAfter: calls)
        let recorder = Recorder()
        client = GPGServiceConnection(retryDelay: .milliseconds(50)) {
            let connection = NSXPCConnection(listenerEndpoint: host.listener.endpoint)
            recorder.add(connection)
            return connection
        }
        client.onAvailabilityChanged = { recorder.report($0) }
        self.host = host
        self.recorder = recorder
    }

    override func tearDown() {
        recorder?.connections.forEach { $0.invalidate() }
        host?.listener.invalidate()
        super.tearDown()
    }

    private func ping() async throws -> String {
        try await Self.ping(client!)
    }

    private static func ping(_ client: GPGServiceConnection) async throws -> String {
        try await Task.detached {
            try await withXPCReply(proxy: client.proxy(onError:)) { proxy, relay in
                proxy.ping { version, error in
                    if let error { relay.resume(throwing: error); return }
                    relay.resume(returning: version ?? "")
                }
            }
        }.value
    }

    /// Polls `condition` until it holds; fails the test after `timeout`.
    private func waitUntil(timeout: Duration = .seconds(10), _ condition: () -> Bool) async throws {
        let deadline = ContinuousClock.now + timeout
        while !condition() {
            guard ContinuousClock.now < deadline else { XCTFail("timed out"); return }
            try await Task.sleep(for: .milliseconds(10))
        }
    }

    /// The host app restarting while Mail is idle interrupts the connection.
    /// The connection stays usable (launchd starts the host app again on the
    /// next message), so it must not report the host app as unavailable: the
    /// extension would then never ping again and every compose window would
    /// offer no signing or encryption.
    func testInterruptionKeepsTheHostAppAvailable() async throws {
        start()
        _ = try await ping()
        let connection = try XCTUnwrap(recorder.connections.first)

        connection.interruptionHandler?()

        XCTAssertEqual(recorder.reported.last, true)
        let answer = try await ping()
        XCTAssertEqual(answer, "ok")
        XCTAssertEqual(recorder.connections.count, 1)
    }

    /// Calls in flight when the host app goes away all fail with an
    /// interruption. The connection survives that, so they must neither
    /// replace it (each failure used to schedule a reconnect of its own, every
    /// one a new connection and a new host-side service) nor report the host
    /// app unavailable.
    func testFailedCallsKeepTheConnection() async throws {
        start(hostDropsAfter: 3)
        let client = client!
        let failures = await withTaskGroup(of: Int?.self) { group in
            for _ in 0..<3 {
                group.addTask {
                    do { _ = try await Self.ping(client); return nil } catch { return (error as NSError).code }
                }
            }
            return await group.reduce(into: []) { $0.append($1) }
        }
        XCTAssertEqual(failures, Array(repeating: NSXPCConnectionInterrupted, count: 3))

        // Several retry delays: any reconnect that was scheduled has run.
        try await Task.sleep(for: .milliseconds(500))
        let answer = try await ping()
        XCTAssertEqual(answer, "ok")
        XCTAssertEqual(recorder.connections.count, 1)
        XCTAssertFalse(recorder.reported.contains(false))
    }

    /// A ping in flight when the host app restarts fails with an interruption.
    /// The interruption handler reports the host app as unknown; if the failed
    /// ping then reported it unavailable, landing after that handler, nothing
    /// would reset it and every compose window would offer nothing.
    func testInterruptedPingLeavesReachabilityUnknown() async throws {
        start(hostDropsAfter: 1)
        do {
            _ = try await ping()
            XCTFail("the host app dropped the call")
        } catch {
            XCTAssertNil(GPGServiceConnection.availability(afterFailedPing: error))
        }
    }

    /// No connection, or a dead one: the host app is unreachable.
    func testUnreachableHostAppIsUnavailable() {
        let notRunning = GPGXPCError.make(.hostAppNotRunning, message: GPGXPCError.hostAppNotRunningMessage)
        let invalidated = NSError(domain: NSCocoaErrorDomain, code: NSXPCConnectionInvalid)
        XCTAssertEqual(GPGServiceConnection.availability(afterFailedPing: notRunning), .hostAppNotRunning)
        XCTAssertEqual(GPGServiceConnection.availability(afterFailedPing: invalidated), .hostAppNotRunning)
    }

    /// An invalidated connection is replaced once, after the retry delay.
    func testInvalidationReconnectsOnce() async throws {
        start()
        _ = try await ping()
        let connection = try XCTUnwrap(recorder.connections.first)

        connection.invalidate()
        // Waits for the reconnect rather than a fixed time: under load the
        // invalidation handler and the retry delay can take longer than that.
        let recorder = recorder!
        try await waitUntil { recorder.reported.count >= 3 }

        XCTAssertEqual(recorder.connections.count, 2)
        XCTAssertEqual(recorder.reported, [true, false, true])
        let answer = try await ping()
        XCTAssertEqual(answer, "ok")
        XCTAssertEqual(recorder.connections.count, 2)
    }
}

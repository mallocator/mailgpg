// GPGServiceConnection.swift
// Shared — add to both MailGPG and MailGPGExtension targets
//
// Only the extension uses it; it lives in Shared so the tests can run it
// against a real XPC connection.

import Foundation
import os

private let xpcLog = Logger(subsystem: "net.pyxzl.mailgpg", category: "xpc")

/// Whether the helper can sign and encrypt, as far as a ping tells.
nonisolated enum HelperAvailability: Sendable {
    case available
    case hostAppNotRunning
    /// The helper answers, but finds no gpg.
    case gpgNotFound

    /// Why Mail can't sign or encrypt; `nil` when it can.
    var error: NSError? {
        switch self {
        case .available: nil
        case .hostAppNotRunning: GPGXPCError.make(.hostAppNotRunning, message: GPGXPCError.hostAppNotRunningMessage)
        case .gpgNotFound: GPGXPCError.make(.gpgNotFound, message: GPGXPCError.gpgNotFoundMessage)
        }
    }
}

/// Manages the lifecycle of the XPC connection from the extension to the host app.
///
/// ## Ownership
/// `GPGService` (the actor) holds the single instance of this class.
/// Don't create it anywhere else.
///
/// ## Connection states
///
///   nil connection → connect() → connected
///                                    │
///                         interruptionHandler (host app crashed/restarted)
///                                    │
///                              XPC auto-reconnects on next message send
///                                    │
///                         invalidationHandler (host app quit cleanly)
///                                    │
///                              connection = nil, reconnect scheduled
///                                    │
///                         after delay → connect() again (up to maxRetries)
///                                    │
///                         limit reached → stays nil until the next call
///
/// The retries count per outage. A new connection proves nothing: one to a
/// helper that can't be reached is made just the same, then invalidated. So
/// the count starts again only when the helper answers a call, or once the
/// limit is reached: the next call then connects, with retries of its own.
///
/// There is at most one connection: `connect()` does nothing while one exists,
/// and only the current connection's invalidation drops it. A failed call
/// leaves the connection alone; if the failure invalidated it, its
/// invalidation handler runs too.
///
nonisolated final class GPGServiceConnection: @unchecked Sendable {

    // MARK: - Configuration

    private let maxRetries = 3
    private let retryDelay: Duration
    private let makeConnection: () -> NSXPCConnection

    // MARK: - State

    private var connection: NSXPCConnection?
    /// Reconnects scheduled since the helper last answered.
    private var retryCount = 0
    /// The scheduled reconnect. At most one waits.
    private var reconnect: Task<Void, Never>?

    /// Guards the mutable fields.
    ///
    /// `proxy(onError:)` is called from the GPGService actor, but XPC delivers its
    /// interruption and invalidation handlers on its own queues, and the
    /// reconnect runs in a detached Task — so these are written from several
    /// threads with no relationship to each other. Concurrent access to a
    /// Swift var is undefined behaviour, and here it would corrupt an object
    /// reference.
    private let lock = NSLock()

    // Called by GPGService when availability changes, so it can update
    // any published state the UI observes. `true`: a usable connection exists
    // (whether the host app answers on it is not known yet); `false`: none.
    var onAvailabilityChanged: ((Bool) -> Void)?

    /// `makeConnection` returns a new, unconfigured connection to the host app;
    /// tests pass one to an in-process listener.
    init(retryDelay: Duration = .seconds(2),
         makeConnection: @escaping () -> NSXPCConnection = {
             NSXPCConnection(machServiceName: "net.pyxzl.mailgpg.gpgservice")
         }) {
        self.retryDelay = retryDelay
        self.makeConnection = makeConnection
    }

    // MARK: - Public API

    /// One XPC call whose await always finishes: the proxy is made per call, and
    /// its error handler fails the call when NSXPC drops the reply block.
    func call<T: Sendable>(_ send: (GPGXPCProtocol, OneShotRelay<T>) -> Void) async throws -> T {
        do {
            let result = try await withXPCReply(proxy: proxy(onError:), send)
            helperAnswered()
            return result
        } catch {
            // An error of the helper's own is an answer too.
            if let code = GPGXPCError(nsError: error), code != .hostAppNotRunning { helperAnswered() }
            throw error
        }
    }

    private func helperAnswered() {
        lock.withLock { retryCount = 0 }
    }

    /// Returns a proxy object to call `GPGXPCProtocol` methods on.
    /// Throws `GPGXPCError.hostAppNotRunning` if no connection is available.
    ///
    /// `onError` runs when a call made on this proxy fails at the XPC layer.
    /// NSXPC then never calls the method's reply block, so `onError` is the
    /// caller's only chance to fail whatever awaits that reply — see
    /// `withXPCReply`.
    private func proxy(onError: @escaping @Sendable (Error) -> Void) throws -> GPGXPCProtocol {
        connect()

        lock.lock()
        let current = connection
        lock.unlock()

        guard let conn = current else {
            throw GPGXPCError.make(.hostAppNotRunning,
                message: GPGXPCError.hostAppNotRunningMessage)
        }

        // `remoteObjectProxyWithErrorHandler` returns a proxy object.
        // Any XPC error that occurs mid-call is delivered to the error handler,
        // which hands it back to the caller. The connection's own handlers
        // track availability: one call failing says nothing the interruption
        // or invalidation handler doesn't, and every call in flight fails.
        let proxy = conn.remoteObjectProxyWithErrorHandler { error in
            let nsError = error as NSError
            xpcLog.error("remote error domain=\(nsError.domain, privacy: .public) code=\(nsError.code)")
            onError(error)
        }

        // We configured the interface with GPGXPCProtocol, so XPC hands back a
        // proxy that conforms to it; anything else is an unusable connection.
        guard let typed = proxy as? GPGXPCProtocol else {
            throw GPGXPCError.make(.hostAppNotRunning,
                message: "XPC proxy does not conform to GPGXPCProtocol.")
        }
        return typed
    }

    /// What a failed ping says about the helper: `nil` (unknown) for an
    /// interruption, `.gpgNotFound` when it answered so, and otherwise that it
    /// is not running.
    ///
    /// A ping in flight when the host app restarts fails with an interruption.
    /// The connection survives it, and its interruption handler already set
    /// reachability to unknown; the ping's result can land after that, and a
    /// `.hostAppNotRunning` then would never be reset.
    static func availability(afterFailedPing error: Error) -> HelperAvailability? {
        let nsError = error as NSError
        if nsError.domain == NSCocoaErrorDomain && nsError.code == NSXPCConnectionInterrupted {
            return nil
        }
        return GPGXPCError(nsError: error) == .gpgNotFound ? .gpgNotFound : .hostAppNotRunning
    }

    // MARK: - Connection management

    private func connect() {
        lock.lock()
        guard connection == nil else { lock.unlock(); return }
        let conn = makeConnection()

        // Tell XPC what protocol the host app (remote side) implements.
        let interface = NSXPCInterface(with: GPGXPCProtocol.self)

        // XPC needs to know about [String] parameters explicitly — without this,
        // any method that sends an array of strings across the boundary will be
        // rejected at runtime. We register each affected method here.
        configureArrayTypes(on: interface)
        conn.remoteObjectInterface = interface

        // Interruption = host app crashed or restarted. The connection stays
        // usable: launchd starts the host app again on the next message. So
        // availability goes back to unknown rather than to unavailable, which
        // nothing would ever reset, and the next compose window pings.
        conn.interruptionHandler = { [weak self] in
            xpcLog.error("connection interrupted — host app may have crashed")
            self?.setAvailable(true)
        }

        // Invalidation = host app quit cleanly or was killed. The connection
        // object is now dead and must be replaced. We schedule a reconnect.
        conn.invalidationHandler = { [weak self, weak conn] in
            xpcLog.info("connection invalidated — host app quit")
            if let conn { self?.handleInvalidation(of: conn) }
        }

        connection = conn
        // A call may connect before the scheduled reconnect does.
        reconnect?.cancel()
        reconnect = nil
        lock.unlock()
        // Reported before the resume: an unreachable helper invalidates the
        // connection right after it, and that report must come last.
        setAvailable(true)
        // Resumed only once it is `connection`, so its handlers find it there.
        conn.resume()
        xpcLog.info("connection to the host app opened")
    }

    private func handleInvalidation(of conn: NSXPCConnection) {
        lock.lock()
        guard connection === conn else { lock.unlock(); return }
        connection = nil
        let attempts = retryCount
        if attempts < maxRetries {
            retryCount += 1
            // `Task` here runs in the Swift concurrency pool. We sleep, then try again.
            reconnect = Task { [weak self, retryDelay] in
                do { try await Task.sleep(for: retryDelay) } catch { return }
                self?.connect()
            }
        } else {
            retryCount = 0
        }
        lock.unlock()
        setAvailable(false)

        if attempts < maxRetries {
            xpcLog.info("scheduled reconnect attempt \(attempts + 1)/\(self.maxRetries)")
        } else {
            xpcLog.error("max reconnect attempts reached — waiting for the next request")
        }
    }

    private func setAvailable(_ value: Bool) {
        lock.lock()
        let notify = onAvailabilityChanged
        lock.unlock()
        // Called outside the lock: the callback runs GPGService code, and
        // holding our lock across it invites a deadlock the day that code
        // calls back into this class.
        notify?(value)
    }

    // MARK: - XPC array type registration

    /// XPC is strict about collection types — you must declare that a parameter
    /// is an `NSArray` containing `NSString` elements, otherwise XPC refuses to
    /// send it across the process boundary and crashes at runtime.
    private func configureArrayTypes(on interface: NSXPCInterface) {
        // Metatypes (NSArray.self) are not directly Hashable in Swift.
        // Bridging via AnyObject gives us the Obj-C class object, which
        // IS an NSObject and therefore castable to AnyHashable.
        let stringArray = classSet(NSArray.self, NSString.self)

        // Both encrypt methods now carry two string arrays — the visible
        // recipients and the hidden (BCC) ones. Every array argument needs its
        // own declaration or XPC refuses to send it.

        // encrypt(data:recipientFingerprints:hiddenRecipientFingerprints:reply:)
        let encryptSelector = #selector(GPGXPCProtocol.encrypt(data:recipientFingerprints:hiddenRecipientFingerprints:reply:))
        for index in 1...2 {
            interface.setClasses(stringArray, for: encryptSelector,
                                 argumentIndex: index, ofReply: false)
        }

        // signAndEncrypt(data:signerKeyID:recipientFingerprints:hiddenRecipientFingerprints:reply:)
        let signEncryptSelector = #selector(GPGXPCProtocol.signAndEncrypt(data:signerKeyID:recipientFingerprints:hiddenRecipientFingerprints:reply:))
        for index in 2...3 {
            interface.setClasses(stringArray, for: signEncryptSelector,
                                 argumentIndex: index, ofReply: false)
        }
    }

    /// Builds a `Set<AnyHashable>` from Obj-C class objects.
    /// The bridge `as AnyObject` converts the Swift metatype to an Obj-C class
    /// object. Taking `NSObject.Type` means every class object is an NSObject
    /// instance, which is Hashable, so the conditional cast never drops one.
    private func classSet(_ classes: NSObject.Type...) -> Set<AnyHashable> {
        Set(classes.compactMap { $0 as AnyObject as? AnyHashable })
    }
}

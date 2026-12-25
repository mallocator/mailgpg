// GPGService.swift
// MailGPGExtension (extension only)

import Foundation

// MARK: - HostAppReachability

/// Thread-safe shared state tracking whether the GPG host app can be used.
/// `nil` = not yet checked.
/// Updated by GPGService after ping attempts and connection changes;
/// read by MessageSecurityHandler to drive the compose button indicator.
final class HostAppReachability: @unchecked Sendable {
    static let shared = HostAppReachability()
    private let lock = NSLock()
    private var _availability: HelperAvailability?
    private var _isChecking = false

    var availability: HelperAvailability? {
        get { lock.lock(); defer { lock.unlock() }; return _availability }
        set { lock.lock(); defer { lock.unlock() }; _availability = newValue; _isChecking = false }
    }

    /// Atomically claim the "checking" slot. Returns `true` if this caller
    /// should perform the ping; `false` if another caller is already doing it
    /// or the answer is known. A missing GnuPG is checked every time: nothing
    /// tells the extension that it was installed.
    func beginCheckIfNeeded() -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard _availability == nil || _availability == .gpgNotFound, !_isChecking else { return false }
        _isChecking = true
        return true
    }
}

// MARK: - GPGService

/// The public API surface for GPG operations inside the Mail extension.
///
/// All methods are `async throws` — callers just `await` them like any
/// other async Swift call. Internally this wraps the XPC callback protocol.
///
/// ## Usage
///     let signed = try await GPGService.shared.sign(data: body, signerKeyID: keyID)
actor GPGService {

    static let shared = GPGService()

    private let connection: GPGServiceConnection

    /// Tests pass a connection to an in-process listener and their own defaults
    /// suite; everything else uses `shared`.
    init(connection: GPGServiceConnection = GPGServiceConnection(),
         defaultsSuite: String = "group.net.pyxzl.mailgpg") {
        self.connection = connection
        let defaults = UserDefaults(suiteName: defaultsSuite)
        self.defaults = defaults
        correspondents = CorrespondentStore(defaults: defaults)
        // Seed default keyservers into the shared UserDefaults container so the
        // host app can read them without duplicating the list. An empty list is
        // the user's choice to ask no keyserver.
        if defaults?.stringArray(forKey: "keyservers") == nil {
            defaults?.set(Self.defaultKeyservers, forKey: "keyservers")
        }
        // Permanently wire connection availability changes to HostAppReachability.
        // true  = connected, or interrupted and reconnecting → nil (re-checking, not confirmed yet)
        // false = connection invalidated / host app quit → not running
        connection.onAvailabilityChanged = { available in
            HostAppReachability.shared.availability = available ? nil : .hostAppNotRunning
        }
    }

    // MARK: - XPC calls

    /// One XPC call whose await always finishes: the proxy is made per call, and
    /// its error handler fails the call when NSXPC drops the reply block.
    private func call<T: Sendable>(_ send: (GPGXPCProtocol, OneShotRelay<T>) -> Void) async throws -> T {
        try await withXPCReply(proxy: connection.proxy(onError:), send)
    }

    /// A call that changes the keyring or its trust. Every one goes through here:
    /// decoded messages hold what the old keys said about their signatures, so
    /// they are checked afresh once the call succeeded and `didChange`.
    ///
    /// The helper's weekly key check (`updateCorrespondentKeys`) can't tell the
    /// extension. That is acceptable: it is up to a week late anyway, so an
    /// answer kept until Mail quits or 24 newer messages replace it adds little,
    /// and "Key Not Found" offers Fetch Key, which clears it.
    private func changeKeys<T: Sendable>(didChange: (T) -> Bool = { _ in true },
                                         _ send: (GPGXPCProtocol, OneShotRelay<T>) -> Void) async throws -> T {
        let result = try await call(send)
        if didChange(result) { MessageSecurityHandler.shared.clearDecodeCache() }
        return result
    }

    // MARK: - Diagnostics

    /// Calls the host app and returns its GPG version string.
    /// A successful result confirms the full XPC round-trip is working. Mail's
    /// buttons go by the last result (`HostAppReachability`).
    func ping() async throws -> String {
        do {
            let version: String = try await call { proxy, relay in
                proxy.ping { version, error in
                    if let error { relay.resume(throwing: error); return }
                    relay.resume(returning: version ?? "(no version returned)")
                }
            }
            HostAppReachability.shared.availability = .available
            return version
        } catch {
            HostAppReachability.shared.availability = GPGServiceConnection.availability(afterFailedPing: error)
            throw error
        }
    }

    /// Returns a full snapshot of the GPG environment on the host machine.
    func getSystemStatus() async throws -> SystemStatus {
        try await call { proxy, relay in
            proxy.getSystemStatus { statusJSON, error in
                if let error { relay.resume(throwing: error); return }
                guard let statusJSON else {
                    relay.resume(throwing: GPGXPCError.make(.encodingFailed)); return
                }
                relay.resume(with: statusJSON, as: SystemStatus.self)
            }
        }
    }

    /// Write `pinentry-mac` to `gpg-agent.conf` and restart the agent.
    func fixPinentry() async throws {
        try await call { (proxy, relay: OneShotRelay<Void>) in
            proxy.fixPinentry { error in
                if let error { relay.resume(throwing: error); return }
                relay.resume(returning: ())
            }
        }
    }

    // MARK: - Outgoing

    func sign(data: Data, signerKeyID: String) async throws -> Data {
        try await call { proxy, relay in
            proxy.sign(data: data, signerKeyID: signerKeyID) { result, error in
                relay.resume(with: result, error: error)
            }
        }
    }

    func encrypt(data: Data, recipientFingerprints: [String],
                 hiddenRecipientFingerprints: [String] = []) async throws -> Data {
        try await call { proxy, relay in
            proxy.encrypt(data: data,
                          recipientFingerprints: recipientFingerprints,
                          hiddenRecipientFingerprints: hiddenRecipientFingerprints) { result, error in
                relay.resume(with: result, error: error)
            }
        }
    }

    func signAndEncrypt(data: Data, signerKeyID: String,
                        recipientFingerprints: [String],
                        hiddenRecipientFingerprints: [String] = []) async throws -> Data {
        try await call { proxy, relay in
            proxy.signAndEncrypt(data: data, signerKeyID: signerKeyID,
                                 recipientFingerprints: recipientFingerprints,
                                 hiddenRecipientFingerprints: hiddenRecipientFingerprints) { result, error in
                relay.resume(with: result, error: error)
            }
        }
    }

    // MARK: - Incoming

    func decrypt(data: Data) async throws -> (plaintext: Data, status: SecurityStatus) {
        try await call { proxy, relay in
            proxy.decrypt(data: data) { plaintextData, statusJSON, error in
                if let error {
                    relay.resume(throwing: error)
                    return
                }
                // Both values must be present on success.
                guard let plaintextData, let statusJSON else {
                    relay.resume(throwing: GPGXPCError.make(.encodingFailed))
                    return
                }
                do {
                    let status = try xpcDecode(SecurityStatus.self, from: statusJSON)
                    relay.resume(returning: (plaintextData, status))
                } catch {
                    relay.resume(throwing: error)
                }
            }
        }
    }

    func verify(data: Data, signature: Data) async throws -> SecurityStatus {
        try await call { proxy, relay in
            proxy.verify(data: data, signature: signature) { statusJSON, error in
                if let error { relay.resume(throwing: error); return }
                guard let statusJSON else {
                    relay.resume(throwing: GPGXPCError.make(.encodingFailed))
                    return
                }
                relay.resume(with: statusJSON, as: SecurityStatus.self)
            }
        }
    }

    // MARK: - Key management

    func lookupKey(email: String) async throws -> KeyInfo? {
        let result: (json: Data?, changed: Bool) = try await changeKeys(didChange: \.changed) { proxy, relay in
            proxy.lookupKey(email: email) { keyInfoJSON, changed, error in
                if let error { relay.resume(throwing: error); return }
                relay.resume(returning: (keyInfoJSON, changed))
            }
        }
        // nil data with no error means the key simply doesn't exist.
        return try result.json.map { try xpcDecode(KeyInfo.self, from: $0) }
    }

    /// Fetch the key with `keyID` from the keyservers; nil when every one answered
    /// that it lacks the key.
    /// Only on the reader's request: see `GPGXPCProtocol.fetchKey`.
    func fetchKey(keyID: String) async throws -> KeyInfo? {
        try await changeKeys(didChange: { $0 != nil }) { proxy, relay in
            proxy.fetchKey(keyID: keyID) { keyInfoJSON, error in
                if let error { relay.resume(throwing: error); return }
                guard let keyInfoJSON else {
                    relay.resume(returning: Optional<KeyInfo>.none)
                    return
                }
                do {
                    relay.resume(returning: try xpcDecode(KeyInfo.self, from: keyInfoJSON))
                } catch {
                    relay.resume(throwing: error)
                }
            }
        }
    }

    func listSecretKeys() async throws -> [KeyInfo] {
        try await call { proxy, relay in
            proxy.listSecretKeys { keyListJSON, error in
                if let error { relay.resume(throwing: error); return }
                guard let keyListJSON else {
                    relay.resume(returning: [])
                    return
                }
                relay.resume(with: keyListJSON, as: [KeyInfo].self)
            }
        }
    }

    func previewKey(_ keyData: Data) async throws -> KeyImportPreview {
        let json: Data = try await call { proxy, relay in
            proxy.previewKey(keyData: keyData) { data, error in
                relay.resume(with: data, error: error)
            }
        }
        return try xpcDecode(KeyImportPreview.self, from: json)
    }

    func importKey(_ keyData: Data, fingerprint: String) async throws -> KeyInfo {
        let json: Data = try await changeKeys { proxy, relay in
            proxy.importKey(keyData: keyData, fingerprint: fingerprint) { data, error in
                relay.resume(with: data, error: error)
            }
        }
        return try xpcDecode(KeyInfo.self, from: json)
    }

    func importAutocryptKey(_ keyData: Data, addr: String) async throws -> KeyInfo {
        // Most mails bring a key already here, and those must not empty the cache.
        let result: (json: Data, changed: Bool) = try await changeKeys(didChange: \.changed) { proxy, relay in
            proxy.importAutocryptKey(keyData: keyData, addr: addr) { data, changed, error in
                if let error { relay.resume(throwing: error); return }
                guard let data else { relay.resume(throwing: GPGXPCError.make(.encodingFailed)); return }
                relay.resume(returning: (data, changed))
            }
        }
        return try xpcDecode(KeyInfo.self, from: result.json)
    }

    func exportAutocryptKey(fingerprint: String, addr: String) async throws -> Data {
        try await call { proxy, relay in
            proxy.exportAutocryptKey(fingerprint: fingerprint, addr: addr) { data, error in
                relay.resume(with: data, error: error)
            }
        }
    }

    // MARK: - Autocrypt

    /// Whether outgoing mail carries an Autocrypt header. Off by default.
    nonisolated func getAutocryptEnabled() -> Bool {
        defaults?.bool(forKey: "autocryptEnabled") ?? false
    }

    nonisolated func setAutocryptEnabled(_ enabled: Bool) {
        defaults?.set(enabled, forKey: "autocryptEnabled")
    }

    func listPublicKeys() async throws -> [KeyInfo] {
        try await call { proxy, relay in
            proxy.listPublicKeys { keyListJSON, error in
                if let error { relay.resume(throwing: error); return }
                guard let keyListJSON else {
                    relay.resume(returning: [])
                    return
                }
                relay.resume(with: keyListJSON, as: [KeyInfo].self)
            }
        }
    }

    func deleteKey(fingerprint: String) async throws {
        try await changeKeys { (proxy, relay: OneShotRelay<Void>) in
            proxy.deleteKey(fingerprint: fingerprint) { error in
                if let error { relay.resume(throwing: error); return }
                relay.resume(returning: ())
            }
        }
    }

    func lsignKey(fingerprint: String) async throws {
        try await changeKeys { (proxy, relay: OneShotRelay<Void>) in
            proxy.lsignKey(fingerprint: fingerprint) { error in
                if let error { relay.resume(throwing: error); return }
                relay.resume(returning: ())
            }
        }
    }

    func setTrust(fingerprint: String, level: TrustLevel) async throws {
        try await changeKeys { (proxy, relay: OneShotRelay<Void>) in
            proxy.setTrust(fingerprint: fingerprint, level: level.rawValue) { error in
                if let error { relay.resume(throwing: error); return }
                relay.resume(returning: ())
            }
        }
    }

    // MARK: - Default signing key (UserDefaults, no XPC needed)

    /// UserDefaults is thread-safe; the SDK does not mark it Sendable.
    nonisolated(unsafe) private let defaults: UserDefaults?

    func getDefaultSigningKey() -> String? {
        defaults?.string(forKey: "defaultSigningKeyFingerprint")
    }

    func setDefaultSigningKey(_ fingerprint: String?) {
        defaults?.set(fingerprint, forKey: "defaultSigningKeyFingerprint")
    }

    // MARK: - Keyservers (UserDefaults, no XPC needed)

    /// Only servers that verify address ownership before serving a UID.
    ///
    /// keyserver.ubuntu.com and the rest of the SKS lineage accept an upload
    /// from anyone claiming any address, so a stranger can publish a key
    /// bearing your correspondent's email and have it auto-imported and used.
    /// Add one back manually in Keyserver settings if you knowingly need it.
    static let defaultKeyservers = [
        "hkps://keys.openpgp.org",
        "hkps://keys.mailvelope.com",
    ]

    // MARK: - Pinned recipient keys and evidence of PGP use

    let correspondents: CorrespondentStore

    nonisolated func recordEncryptedSend(to email: String) {
        correspondents.recordEncryptedSend(to: email)
    }

    nonisolated func recordPGPReceived(from email: String) {
        correspondents.recordPGPReceived(from: email)
    }

    nonisolated func hasPGPEvidence(for email: String) -> Bool {
        correspondents.hasPGPEvidence(for: email)
    }

    // MARK: - Compose preferences

    /// Whether signing and encryption are offered only for addresses with
    /// evidence of PGP use.
    ///
    /// Off by default. The policy withholds a working feature on the strength
    /// of a judgement about someone else's mail client, so it should be a
    /// choice rather than something that quietly happens to you — and when it
    /// misjudges, the symptom is an extension that appears broken.
    nonisolated func getKnownCorrespondentsOnly() -> Bool {
        defaults?.object(forKey: "knownCorrespondentsOnly") as? Bool ?? false
    }

    nonisolated func setKnownCorrespondentsOnly(_ enabled: Bool) {
        defaults?.set(enabled, forKey: "knownCorrespondentsOnly")
    }

    /// Whether outgoing encrypted mail hides its Subject line. Off by default.
    nonisolated func getProtectSubject() -> Bool {
        defaults?.bool(forKey: "protectSubject") ?? false
    }

    nonisolated func setProtectSubject(_ enabled: Bool) {
        defaults?.set(enabled, forKey: "protectSubject")
    }

    nonisolated func getKeyservers() -> [String] {
        defaults?.stringArray(forKey: "keyservers") ?? Self.defaultKeyservers
    }

    nonisolated func setKeyservers(_ servers: [String]) {
        defaults?.set(servers, forKey: "keyservers")
    }
}

// MARK: - Relay helpers

/// Makes resuming a relay from an XPC reply block more concise.
private extension OneShotRelay where T == Data {
    func resume(with result: Data?, error: Error?) {
        if let error { resume(throwing: error); return }
        guard let result else { resume(throwing: GPGXPCError.make(.encodingFailed)); return }
        resume(returning: result)
    }
}

private extension OneShotRelay where T: Decodable {
    /// Decode JSON data and resume the relay with the decoded value.
    func resume(with data: Data, as type: T.Type) {
        do {
            resume(returning: try xpcDecode(type, from: data))
        } catch {
            resume(throwing: error)
        }
    }
}

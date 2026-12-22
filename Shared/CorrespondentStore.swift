// CorrespondentStore.swift
// Shared — add to both MailGPG and MailGPGExtension targets

import Foundation

/// What the extension remembers per address: the key last used for it, and
/// evidence that its owner uses PGP.
///
/// Each kind is one dictionary in `UserDefaults`, keyed by the lowercased
/// address. `UserDefaults` guards single reads and writes only, and Mail calls
/// the extension on several threads, so each read-change-write holds the lock:
/// otherwise two at once lose a record, and a lost pin lets the next key for
/// that address pass as first contact. Use one instance per process.
///
/// Lives in `Shared` so it can be tested; the extension's own sources are not
/// compiled into `MailGPGTests`.
nonisolated final class CorrespondentStore: @unchecked Sendable {

    /// The names under which existing installs hold their records. The host app
    /// reads them too; it writes only its own (`CorrespondentStore+KeyCheck`),
    /// so the two processes never change the same one.
    enum Name {
        static let pinnedKeys = "pinnedKeys"
        static let encryptedSends = "encryptedSendsByAddress"
        static let pgpReceived = "pgpReceivedFromAddress"
        static let wkdKeys = "wkdKeyForAddress"
    }

    private let defaults: UserDefaults?
    private let lock = NSLock()

    init(defaults: UserDefaults?) {
        self.defaults = defaults
    }

    // MARK: - Pinned recipient keys (trust on first use)

    /// The fingerprint last used for this address, if any.
    func pinnedFingerprint(for email: String) -> String? {
        records(Name.pinnedKeys)[email.lowercased()]
    }

    /// Record the fingerprint now in use for this address.
    func pin(fingerprint: String, for email: String) {
        update(Name.pinnedKeys, for: email) { _ in fingerprint }
    }

    // MARK: - Evidence that a correspondent actually uses PGP

    /// Note that we successfully encrypted a message to this address.
    func recordEncryptedSend(to email: String) {
        update(Name.encryptedSends, for: email) { _ in Date() }
    }

    /// Note that a signed or encrypted message arrived from this address, or
    /// that it advertised a key by Autocrypt.
    func recordPGPReceived(from email: String) {
        recordToday(Name.pgpReceived, for: email)
    }

    /// Note that this address publishes a key through Web Key Directory.
    func recordWKDKey(for email: String) {
        recordToday(Name.wkdKeys, for: email)
    }

    /// Whether this address has ever demonstrated it can handle PGP.
    ///
    /// A key on a keyserver is not evidence — anyone can upload one, nothing
    /// ever expires off, and a key its owner forgot ten years ago looks exactly
    /// like a live one. A key served from the recipient's own domain by Web Key
    /// Directory is different: someone maintains that publication today.
    ///
    /// Evidence is therefore: mail they sent with PGP on it, mail we
    /// successfully encrypted to them before, or a key published via WKD.
    func hasPGPEvidence(for email: String) -> Bool {
        [Name.encryptedSends, Name.pgpReceived, Name.wkdKeys].contains { name in
            let dates: [String: Date] = records(name)
            return dates[email.lowercased()] != nil
        }
    }

    // MARK: - Storage

    func records<Value>(_ name: String) -> [String: Value] {
        defaults?.dictionary(forKey: name) as? [String: Value] ?? [:]
    }

    /// Only writes when the day changed, so routine mail reading does not
    /// rewrite the defaults on every message Mail indexes.
    private func recordToday(_ name: String, for email: String) {
        update(name, for: email) { (seen: Date?) in
            if let seen, Calendar.current.isDateInToday(seen) { return nil }
            return Date()
        }
    }

    /// Replace the record for `email` with what `change` makes of the current
    /// one; nil writes nothing.
    func update<Value>(_ name: String, for email: String, change: (Value?) -> Value?) {
        let key = email.lowercased()
        lock.withLock {
            var map: [String: Value] = records(name)
            guard let new = change(map[key]) else { return }
            map[key] = new
            defaults?.set(map, forKey: name)
        }
    }
}

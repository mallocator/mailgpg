// CorrespondentStore+KeyCheck.swift
// MailGPG (host app only)

import Foundation

/// The records of the weekly key check, which only the host app keeps.
extension CorrespondentStore {

    private enum CheckName {
        static let keyChecks = "keyCheckedForAddress"
        static let replacements = "replacementKeyForAddress"
    }

    /// How long after one check an address is due for the next.
    static let keyCheckInterval: TimeInterval = 7 * 24 * 60 * 60

    /// The addresses you have encrypted to whose keys were not checked in the
    /// week before `date`.
    func addressesDueForKeyCheck(at date: Date) -> [String] {
        let sends: [String: Date] = records(Name.encryptedSends)
        let checks: [String: Date] = records(CheckName.keyChecks)
        return sends.keys.filter { address in
            checks[address].map { date.timeIntervalSince($0) >= Self.keyCheckInterval } ?? true
        }.sorted()
    }

    func recordKeyCheck(for email: String, at date: Date) {
        update(CheckName.keyChecks, for: email) { _ in date }
    }

    /// The key this address's mail domain published in place of the pinned one
    /// when last checked.
    func replacementKey(for email: String) -> String? {
        let fingerprint: String? = records(CheckName.replacements)[email.lowercased()]
        return fingerprint?.isEmpty == false ? fingerprint : nil
    }

    /// Record the replacement; nil when the domain publishes the pinned key.
    func recordReplacementKey(_ fingerprint: String?, for email: String) {
        // An empty string stands for none: `update` can't remove a record.
        guard fingerprint != nil || replacementKey(for: email) != nil else { return }
        update(CheckName.replacements, for: email) { _ in fingerprint ?? "" }
    }
}

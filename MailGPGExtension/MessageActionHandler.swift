// MessageActionHandler.swift
// MailGPGExtension

import MailKit
import os

private let log = Logger(subsystem: "net.pyxzl.mailgpg", category: "actions")

/// Runs as Mail downloads messages. Its only job is harvesting Autocrypt keys —
/// this is the sole hook that sees plaintext mail, since the security handler
/// deliberately ignores anything without PGP content.
///
/// Note the reach of this hook, because it bounds the feature: MailKit invokes
/// it only for messages delivered to the Inbox, only at download time, and
/// never retroactively. Mail that the same Mail instance sent, that a server
/// files elsewhere, or that arrived before the extension was installed is never
/// offered here. For Autocrypt that is the right scope anyway — you want keys
/// from mail people send you.
/// Holds no state, so one instance serves every thread Mail calls it from.
final class MessageActionHandler: NSObject, MEMessageActionHandler, @unchecked Sendable {

    static let shared = MessageActionHandler()

    /// Headers this handler needs. MailKit supplies only what a handler asks
    /// for, so without this `message.headers` arrives empty and the Autocrypt
    /// header can never be found. It is an optional protocol requirement, which
    /// is why omitting it failed silently rather than at compile time.
    @objc var requiredHeaders: [String] {
        ["Autocrypt", "From"]
    }

    func decideAction(for message: MEMessage, completionHandler: @escaping (MEMessageActionDecision?) -> Void) {
        harvestAutocryptKey(from: message)
        // No action on the message itself.
        completionHandler(nil)
    }

    // MARK: - Autocrypt

    private func harvestAutocryptKey(from message: MEMessage) {
        guard GPGService.shared.getAutocryptEnabled() else { return }
        // Header names are case-insensitive, so repeats may differ in case.
        let values = (message.headers ?? [:])
            .filter { $0.key.lowercased() == "autocrypt" }
            .flatMap(\.value)
        guard !values.isEmpty else { return }

        guard let parsed = AutocryptHeader.usable(in: values, from: message.fromAddress.bareAddress) else {
            log.info("autocrypt: \(values.count) header(s) present, but not exactly one valid for the From address")
            return
        }

        Task {
            do {
                _ = try await GPGService.shared.importAutocryptKey(parsed.keyData, addr: parsed.addr)
                // Advertising a key by Autocrypt is a statement that this
                // correspondent handles PGP, which is what decides whether we
                // offer signing and encryption when writing back.
                GPGService.shared.recordPGPReceived(from: parsed.addr)
                log.info("autocrypt: imported a key for the sender")
            } catch {
                log.error("autocrypt: import failed")
            }
        }
    }
}

// SigningStatus.swift
// MailGPGExtension

import Foundation

/// Whether mail from the compose window's From address can be signed, as the
/// compose panel shows it.
enum SigningStatus: Equatable {
    /// The keys are not known yet.
    case checking
    case available
    /// With the reason shown to the user.
    case unavailable(String)

    /// Decided by the rule the send uses, so the panel promises nothing the
    /// send then refuses.
    init(sender: String, secretKeys: [KeyInfo], at date: Date = Date()) {
        if sender.isEmpty {
            self = .unavailable("The message has no From address.")
        } else if OutgoingMessage.signingKey(for: sender, in: secretKeys, preferred: nil, at: date) != nil {
            // The preferred key only decides between several that can sign.
            self = .available
        } else {
            self = .unavailable(Self.reason(sender: sender, secretKeys: secretKeys, at: date))
        }
    }

    /// gpg marks every user ID of an expired or revoked key the same way, so
    /// such a key has no `emails`; only its first address, `email`, is left to
    /// recognise it by. Reached at another address it gets the general reason.
    private static func reason(sender: String, secretKeys: [KeyInfo], at date: Date) -> String {
        let unusable = secretKeys.filter {
            !$0.isUsable(at: date) && ($0.emails.contains(sender) || $0.email.lowercased() == sender)
        }
        // An expired key can be renewed, a revoked one can't: name the one to act on.
        if unusable.contains(where: { !$0.isRevoked }) { return "Your key for \(sender) has expired." }
        if !unusable.isEmpty { return "Your key for \(sender) was revoked." }
        return "No usable secret key for \(sender)."
    }

    /// `sender` is read once the keys are known: From may have changed meanwhile.
    @MainActor
    static func load(sender: () -> String, secretKeys: () async throws -> [KeyInfo]) async -> SigningStatus {
        do {
            let keys = try await secretKeys()
            return SigningStatus(sender: sender(), secretKeys: keys)
        } catch {
            return .unavailable("Your secret keys could not be read.")
        }
    }
}

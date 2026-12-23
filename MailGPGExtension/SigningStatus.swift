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
        if OutgoingMessage.signingKey(for: sender, in: secretKeys, preferred: nil, at: date) != nil {
            // The preferred key only decides between several that can sign.
            self = .available
        } else {
            self = .unavailable(OutgoingMessage.noSigningKeyReason(for: sender, in: secretKeys, at: date))
        }
    }

    /// `sender` is read once the keys are known: From may have changed meanwhile.
    @MainActor
    static func load(sender: () -> String, secretKeys: () async throws -> [KeyInfo]) async -> SigningStatus {
        do {
            let keys = try await secretKeys()
            return SigningStatus(sender: sender(), secretKeys: keys)
        } catch {
            // A message from the helper says why; the system's own wording of an error doesn't.
            let reason = (error as NSError).userInfo[NSLocalizedDescriptionKey] as? String
            return .unavailable(reason ?? "Your secret keys could not be read.")
        }
    }
}

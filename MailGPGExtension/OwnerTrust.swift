// OwnerTrust.swift
// MailGPGExtension

import Combine

/// The Owner Trust picker of one key: what it shows and what gpg has.
@MainActor
final class OwnerTrust: ObservableObject {
    /// What the picker shows: your choice while it is being saved, otherwise what gpg has.
    @Published var shown: TrustLevel
    @Published private(set) var isSaving = false

    private var saved: TrustLevel
    private let fingerprint: String
    private let service: GPGService

    init(key: KeyInfo, service: GPGService = .shared) {
        shown = key.trustLevel
        saved = key.trustLevel
        fingerprint = key.fingerprint
        self.service = service
    }

    /// Saves `shown`, one save at a time: a choice made meanwhile is saved after it by the call already running.
    /// Throws when the last choice wasn't saved; `shown` is then back at what gpg has.
    func save() async throws {
        guard !isSaving else { return }
        isSaving = true
        defer { isSaving = false }
        while shown != saved {
            let level = shown
            do {
                try await service.setTrust(fingerprint: fingerprint, level: level)
                saved = level
            } catch {
                // A lost answer can hide that gpg did set it. Without a helper to ask, nothing changed as far as we know.
                if let key = try? await service.listPublicKeys().first(where: { $0.fingerprint == fingerprint }) {
                    saved = key.trustLevel
                }
                guard shown == level else { continue }
                shown = saved
                throw error
            }
        }
    }
}

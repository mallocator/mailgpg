// ComposeSessionHandler.swift
// MailGPGExtension

import MailKit
import os

private let log = Logger(subsystem: "net.pyxzl.mailgpg", category: "compose")

extension MEEmailAddress {
    /// Bare email address, stripped of any RFC 2822 display name and angle brackets.
    var bareAddress: String { IncomingMessage.bareAddress(rawString) }
}

/// MailKit marks `MEComposeSessionHandler` main-actor, but Mail calls the
/// session, annotation and header methods on an XPC queue, and Swift 6 crashes
/// a main-actor method called there (MGP-68). So the type opts out, like
/// `MessageSecurityHandler`; only the view controller is main-actor. Session
/// state lives in `ComposeStateStore`, whose published values change on the
/// main actor.
nonisolated final class ComposeSessionHandler: NSObject, MEComposeSessionHandler, @unchecked Sendable {

    /// Tests replace this, so they neither read nor write the user's setting.
    var isAutocryptEnabled: () -> Bool = { GPGService.shared.getAutocryptEnabled() }
    /// Tests replace these two, so they don't ask the installed helper.
    var lookupKey: @Sendable (String) async throws -> KeyInfo? = { try await GPGService.shared.lookupKey(email: $0) }
    var listPublicKeys: @Sendable () async throws -> [KeyInfo] = { try await GPGService.shared.listPublicKeys() }
    /// Tests replace this, so they neither read nor write the user's pins.
    var correspondents = GPGService.shared.correspondents
    /// Tests replace this, so they neither read nor write the user's drafts.
    var drafts = DraftEncryption.shared

    // MARK: - Session lifecycle

    func mailComposeSessionDidBegin(_ session: MEComposeSession) {
        log.info("compose session began")
        let state = ComposeStateStore.shared.register(session)
        drafts.opened(session)
        prepareAutocryptHeader(for: session, state: state)
    }

    /// Build this session's Autocrypt header ahead of time.
    ///
    /// `additionalHeaders` has to answer synchronously and GPG lives across an
    /// XPC boundary, so the work happens when the window opens and the result
    /// waits on the session state. If it is not ready by send time the message
    /// simply goes without the header — Autocrypt is opportunistic by design.
    private func prepareAutocryptHeader(for session: MEComposeSession, state: ComposeSessionState) {
        guard isAutocryptEnabled() else { return }
        let sender = session.mailMessage.fromAddress.bareAddress
        guard !sender.isEmpty else { return }

        Task {
            do {
                let secretKeys = try await GPGService.shared.listSecretKeys()
                let preferred = await GPGService.shared.getDefaultSigningKey()
                guard let key = AutocryptHeader.key(for: sender, in: secretKeys, preferred: preferred) else {
                    log.info("autocrypt: no usable key for the From address — no header")
                    return
                }
                let keyData = try await GPGService.shared.exportAutocryptKey(
                    fingerprint: key.fingerprint, addr: sender)
                guard let header = AutocryptHeader.value(for: sender, keyData: keyData) else {
                    log.error("autocrypt: refusing to emit a header that is not safely folded")
                    return
                }
                await MainActor.run { state.autocryptHeader = header }
                log.info("autocrypt: header prepared (\(keyData.count) key bytes)")
            } catch {
                log.error("autocrypt: could not prepare header")
            }
        }
    }

    func mailComposeSessionDidEnd(_ session: MEComposeSession) {
        log.info("compose session ended")
        ComposeStateStore.shared.remove(session.sessionID)
        drafts.closed(session)
        // Closing one compose window used to discard every cached decoded
        // message, so reading mail after writing any meant decrypting it all
        // again. Only drop the caches once no compose window is left, which is
        // the point at which the outgoing-message entries can no longer match
        // anything.
        if ComposeStateStore.shared.isEmpty {
            MessageSecurityHandler.shared.clearUUIDCache()
        }
    }

    // MARK: - Recipient annotations

    func annotateAddressesForSession(_ session: MEComposeSession) async -> [MEEmailAddress: MEAddressAnnotation] {
        guard let state = ComposeStateStore.shared.state(for: session.sessionID) else { return [:] }

        let addresses = session.mailMessage.allRecipientAddresses
        let shouldEncrypt = session.composeContext.shouldEncrypt
        var annotations: [MEEmailAddress: MEAddressAnnotation] = [:]
        var keyStatus: [String: RecipientKeyStatus] = [:]
        var recipientKeys: [String: KeyInfo] = [:]
        let localKeysByEmail: [String: KeyInfo]

        // Mark all as loading immediately so the UI shows spinners right away.
        for address in addresses {
            keyStatus[address.bareAddress] = .loading
            annotations[address] = .success(withLocalizedDescription: "Checking key…")
        }
        await publish(keyStatus, keys: state.recipientKeys, to: state)

        if shouldEncrypt {
            localKeysByEmail = [:]
        } else {
            do {
                localKeysByEmail = localKeys(for: addresses.map(\.bareAddress), in: try await listPublicKeys())
            } catch {
                for address in addresses {
                    let email = address.bareAddress
                    keyStatus[email] = .lookupFailed(error.localizedDescription)
                    annotations[address] = .warning(withLocalizedDescription: "Local key lookup failed")
                }

                await publish(keyStatus, keys: [:], to: state)
                return annotations
            }
        }

        // Look up each recipient's public key via XPC → GPG.
        for address in addresses {
            let email = address.bareAddress
            do {
                let key = shouldEncrypt
                    ? try await lookupKey(email)
                    : localKeysByEmail[email]

                // Trust on first use: remember the fingerprint per address and
                // refuse silently swapping it.
                let pinned = correspondents.pinnedFingerprint(for: email)
                let status = RecipientKeyStatus(key: key, for: email, pinned: pinned)
                keyStatus[email] = status
                recipientKeys[email] = key
                if let key, key.viaWKD { correspondents.recordWKDKey(for: email) }

                switch (status, key) {
                case (.found, let key?):
                    // Either first contact, the same key as last time, or a
                    // key whose user ID for this address the user verified
                    // locally — verifying is the deliberate act that accepts
                    // a replacement.
                    correspondents.pin(fingerprint: key.fingerprint, for: email)
                    annotations[address] = .success(withLocalizedDescription: "Key: \(key.keyID)")
                case (.keyRevoked, let key?):
                    annotations[address] = .error(withLocalizedDescription: "Key \(key.keyID) was revoked")
                case (.keyChanged, let key?):
                    annotations[address] = .error(withLocalizedDescription:
                        "Key changed (was \(String(pinned?.suffix(8) ?? "unknown")), now \(key.keyID))")
                default:
                    let message = shouldEncrypt ? "No public key" : "No local public key"
                    annotations[address] = .warning(withLocalizedDescription: message)
                }
            } catch {
                keyStatus[email] = .lookupFailed(error.localizedDescription)
                let message = shouldEncrypt ? "Key lookup failed" : "Local key lookup failed"
                annotations[address] = .warning(withLocalizedDescription: message)
            }
        }

        await publish(keyStatus, keys: recipientKeys, to: state)
        return annotations
    }

    /// The key per address out of a full listing, chosen as the helper's
    /// `lookupKey` does: one that can encrypt, else the pinned key if it was
    /// revoked, to say so rather than that there is no key.
    private func localKeys(for emails: [String], in listing: [KeyInfo]) -> [String: KeyInfo] {
        var keys = KeyInfo.keysByAddress(listing.filter { $0.isUsable() && $0.canEncrypt },
                                         pinned: correspondents.pinnedFingerprint(for:))
        for email in emails where keys[email] == nil {
            guard let pinned = correspondents.pinnedFingerprint(for: email) else { continue }
            keys[email] = listing.first { $0.fingerprint == pinned && $0.isRevoked }
        }
        return keys
    }

    /// Hand a lookup's result to its window and to the offer policy.
    private func publish(_ status: [String: RecipientKeyStatus], keys: [String: KeyInfo],
                         to state: ComposeSessionState) async {
        ComposeStateStore.shared.recordLookups(status: status, keys: keys)
        await MainActor.run {
            state.recipientKeyStatus = status
            state.recipientKeys = keys
        }
    }

    // MARK: - View controller

    @MainActor
    func viewController(for session: MEComposeSession) -> MEExtensionViewController {
        let state = ComposeStateStore.shared.state(for: session.sessionID) ?? ComposeStateStore.shared.register(session)
        return ComposeSessionViewController(state: state, sender: { session.mailMessage.fromAddress.bareAddress })
    }

    // MARK: - Headers

    func additionalHeaders(for session: MEComposeSession) -> [String: [String]] {
        // X-MailGPG-SessionID lets MessageSecurityHandler.encode() look up the
        // correct ComposeSessionState even when multiple compose windows are open.
        // MEMessageSecurityHandler only receives MEMessage + MEComposeContext, with
        // no direct reference to the originating MEComposeSession — the header is
        // the only clean bridge between the two handler types.
        var headers = ["X-MailGPG-SessionID": [session.sessionID.uuidString]]
        // The header was prepared when the window opened, for the From address it
        // opened with. The user may have turned the setting off since, or switched
        // to another account, where it would name the old address and key.
        if isAutocryptEnabled(),
           let autocrypt = ComposeStateStore.shared.state(for: session.sessionID)?.autocryptHeader,
           AutocryptHeader.parse(autocrypt)?.addr == session.mailMessage.fromAddress.bareAddress {
            headers["Autocrypt"] = [autocrypt]
        }
        return headers
    }

    // MARK: - Send gate

    func allowMessageSendForSession(_ session: MEComposeSession, completion: @escaping (Error?) -> Void) {
        completion(drafts.sendRefusal(for: session))
    }
}

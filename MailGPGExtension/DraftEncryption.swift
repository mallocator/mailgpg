// DraftEncryption.swift
// MailGPGExtension

import Foundation
import MailKit
import os

private let log = Logger(subsystem: "net.pyxzl.mailgpg", category: "encode")

/// Encrypts the copies Mail saves of a message being written, to the user's
/// own key only: the recipients never get a draft, and only the user reopens it.
nonisolated final class DraftEncryption: @unchecked Sendable {

    /// What encrypting a draft asks of the helper. Tests pass their own.
    struct Helper: Sendable {
        var secretKeys: @Sendable () async throws -> [KeyInfo] = {
            try await GPGService.shared.listSecretKeys()
        }
        var preferredKey: @Sendable () async -> String? = {
            await GPGService.shared.getDefaultSigningKey()
        }
        var encrypt: @Sendable (Data, _ fingerprint: String) async throws -> Data = {
            try await GPGService.shared.encrypt(data: $0, recipientFingerprints: [$1])
        }
    }

    private let helper: Helper
    /// The drafts seen encrypted, by Mail's identifier, which stays the same
    /// when a draft is reopened and saved again.
    private var encryptedIDs: Set<String> = []
    private let lock = NSLock()

    init(helper: Helper = Helper()) {
        self.helper = helper
    }

    /// Mail puts one of these headers on the copies it saves, never on the
    /// message it sends.
    static func isDraft(header: (String) -> String?) -> Bool {
        header("x-apple-auto-saved") != nil || header("x-apple-mail-remote-attachments") != nil
    }

    /// Whether to encrypt the draft `id`. One that was encrypted stays so: Mail
    /// does not save the state of the encryption button with a draft, and
    /// saves a reopened one again before the user touches the button.
    func applies(toDraft id: String?, shouldEncrypt: Bool) -> Bool {
        shouldEncrypt || isRemembered(id)
    }

    /// Records that the draft `id` is encrypted.
    func remember(_ id: String?) {
        guard let id else { return }
        lock.withLock { _ = encryptedIDs.insert(id) }
    }

    private func isRemembered(_ id: String?) -> Bool {
        guard let id else { return false }
        return lock.withLock { encryptedIDs.contains(id) }
    }

    /// The draft `id` encrypted to the sender's own key. A failure is returned as
    /// the encryption error: Mail then shows it and saves nothing.
    func encode(_ data: Data, id: String?, sender: String) async -> MEMessageEncodingResult {
        do {
            let keys = try await helper.secretKeys()
            guard let ownKey = OutgoingMessage.sentCopyKey(
                for: sender, in: keys, preferred: await helper.preferredKey()) else {
                return failure(Self.noOwnKeyReason(in: keys), id: id)
            }
            let encrypted = Self.keepingSubject(of: data, in: try await helper.encrypt(data, ownKey.fingerprint))
            remember(id)
            log.info("draft: encrypted to the own key, \(encrypted.count) bytes")
            return MEMessageEncodingResult(
                encodedMessage: MEEncodedOutgoingMessage(rawData: encrypted, isSigned: false, isEncrypted: true),
                signingError: nil, encryptionError: nil)
        } catch {
            return failure(error.localizedDescription, id: id)
        }
    }

    private static func noOwnKeyReason(in keys: [KeyInfo]) -> String {
        OutgoingMessage.lacksSecretHalf(in: keys)
            ? "the secret half of your encryption subkey is not on this Mac, so you could not open the draft here. "
            + "Import it with gpg."
            : "none of your own keys can encrypt."
    }

    /// `encrypted` with the draft's own subject. "Hide subject line" puts "..."
    /// there, and Mail reopens a draft with the outer subject whatever the
    /// decrypted message says, so the user would lose the real one.
    private static func keepingSubject(of draft: Data, in encrypted: Data) -> Data {
        guard let subject = RawMessage.headerValues("subject", in: draft).first,
              RawMessage.headerValues("subject", in: encrypted).first != subject else { return encrypted }
        let eol = RawMessage.usesCRLF(encrypted) ? "\r\n" : "\n"
        return Data("Subject: \(subject)\(eol)".utf8) + RawMessage.removingHeader("subject", from: encrypted)
    }

    private func failure(_ reason: String, id: String?) -> MEMessageEncodingResult {
        log.error("draft: not saved: \(reason, privacy: .private)")
        var text = "This draft was not saved, because it could not be encrypted: \(reason)\n\n"
                 + "The text is still in this window."
        if !isRemembered(id) { text += " To save it readable for your mail provider, turn off encryption." }
        return MEMessageEncodingResult(
            encodedMessage: nil, signingError: nil,
            encryptionError: NSError(domain: "net.pyxzl.mailgpg", code: 9,
                                     userInfo: [NSLocalizedDescriptionKey: text]))
    }

    /// A decrypted draft as Mail gets it: without the "encrypted" mark. Mail
    /// decodes a draft while it saves it, and the mark makes it update the
    /// message in a database the save has locked. With an attachment, both then
    /// wait forever: Mail hangs and the draft is lost (Mail 16.0, macOS 27).
    static func decoded(_ plaintext: Data) -> MEDecodedMessage {
        MEDecodedMessage(
            data: plaintext,
            securityInformation: MEMessageSecurityInformation(
                signers: [], isEncrypted: false, signingError: nil, encryptionError: nil),
            context: nil)
    }
}

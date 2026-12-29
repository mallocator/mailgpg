// DraftEncryption.swift
// MailGPGExtension

import Foundation
import MailKit
import os

private let log = Logger(subsystem: "net.pyxzl.mailgpg", category: "encode")

/// Encrypts the copies Mail saves of a message being written, to the user's
/// own key only: the recipients never get a draft, and only the user reopens it.
nonisolated final class DraftEncryption: @unchecked Sendable {

    static let shared = DraftEncryption(defaults: UserDefaults(suiteName: "group.net.pyxzl.mailgpg"))

    /// What a draft is recognised by. Mail's identifier stays the same when a
    /// draft is reopened and saved again, but Mail can leave it out of a reopened
    /// one; the Message-ID is there, but can change with a save (mahaupt/mailgpg
    /// 411ebc3). The compose window's context ties the two together.
    struct Identity {
        static let headers = ["x-universally-unique-identifier", "message-id"]

        let ids: [String]
        let context: UUID?

        init(context: UUID? = nil, header: (String) -> String?) {
            self.init(ids: Self.headers.compactMap(header), context: context)
        }

        init(ids: [String], context: UUID?) {
            self.ids = ids
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
                .filter { !$0.isEmpty }
            self.context = context
        }
    }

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
    /// Where the identifiers outlive a restart of Mail; nil keeps them in memory.
    /// UserDefaults is thread-safe; the SDK does not mark it Sendable.
    nonisolated(unsafe) private let defaults: UserDefaults?
    private static let defaultsKey = "encryptedDraftIDs"
    /// Each save can add a Message-ID, so the oldest go first.
    static let idLimit = 2000
    /// The identifiers of the drafts seen encrypted, the latest last.
    private var encryptedIDs: [String]
    /// The compose windows that hold one.
    private var encryptedContexts: Set<UUID> = []
    private let lock = NSLock()

    init(helper: Helper = Helper(), defaults: UserDefaults? = nil) {
        self.helper = helper
        self.defaults = defaults
        encryptedIDs = defaults?.stringArray(forKey: Self.defaultsKey) ?? []
    }

    /// Mail puts one of these headers on the copies it saves, never on the
    /// message it sends.
    static func isDraft(header: (String) -> String?) -> Bool {
        header("x-apple-auto-saved") != nil || header("x-apple-mail-remote-attachments") != nil
    }

    /// Whether to encrypt `draft`. One that was encrypted stays so: Mail
    /// does not save the state of the encryption button with a draft, and
    /// saves a reopened one again before the user touches the button.
    func applies(to draft: Identity, shouldEncrypt: Bool) -> Bool {
        shouldEncrypt || isRemembered(draft)
    }

    /// Records that `draft` is encrypted.
    func remember(_ draft: Identity) {
        lock.withLock {
            if let context = draft.context { encryptedContexts.insert(context) }
            guard !draft.ids.isEmpty, encryptedIDs.suffix(draft.ids.count) != draft.ids[...] else { return }
            encryptedIDs.removeAll(where: draft.ids.contains)
            encryptedIDs = (encryptedIDs + draft.ids).suffix(Self.idLimit)
            defaults?.set(encryptedIDs, forKey: Self.defaultsKey)
        }
    }

    private func isRemembered(_ draft: Identity) -> Bool {
        lock.withLock {
            draft.context.map(encryptedContexts.contains) == true || draft.ids.contains(where: encryptedIDs.contains)
        }
    }

    // MARK: - Compose windows

    /// Ties a window that opens an encrypted draft to it, while Mail still names it.
    func opened(_ session: MEComposeSession) {
        let draft = Self.identity(of: session)
        if isRemembered(draft) { remember(draft) }
    }

    func closed(_ session: MEComposeSession) {
        let context = session.composeContext.contextID
        lock.withLock { _ = encryptedContexts.remove(context) }
    }

    /// Why Mail should not send the message as it stands: it was a draft saved
    /// encrypted, and the lock is off. Mail need not call `encode` before such a
    /// send, so this is the only place to stop it.
    func sendRefusal(for session: MEComposeSession) -> Error? {
        guard !session.composeContext.shouldEncrypt, isRemembered(Self.identity(of: session)) else { return nil }
        log.info("send: stopped, the draft was encrypted and encryption is off")
        return NSError(
            domain: MEComposeSessionErrorDomain, code: MEComposeSessionError.invalidBody.rawValue,
            userInfo: [NSLocalizedDescriptionKey:
                "This draft was saved encrypted, but encryption is now off, so the message would be sent readable. "
              + "To send it encrypted, cancel and turn on the lock."])
    }

    /// The headers of the message in the window, and of the stored draft it was opened from.
    private static func identity(of session: MEComposeSession) -> Identity {
        let context = session.composeContext
        let original = context.originalMessage.flatMap { $0.state == .draft ? $0 : nil }
        let messages = [session.mailMessage, original].compactMap { $0 }
        let values = Identity.headers.flatMap { name in messages.compactMap { header(name, in: $0) } }
        return Identity(ids: values, context: context.contextID)
    }

    /// Mail can leave a header out of `headers` that the raw message has.
    private static func header(_ name: String, in message: MEMessage) -> String? {
        message.headers?.first { $0.key.lowercased() == name }?.value.first
            ?? message.rawData.flatMap { RawMessage.headerValues(name, in: $0).first }
    }

    // MARK: - Encoding

    /// `draft` encrypted to the sender's own key. A failure is returned as
    /// the encryption error: Mail then shows it and saves nothing.
    func encode(_ data: Data, draft: Identity, sender: String) async -> MEMessageEncodingResult {
        do {
            let keys = try await helper.secretKeys()
            guard let ownKey = OutgoingMessage.sentCopyKey(
                for: sender, in: keys, preferred: await helper.preferredKey()) else {
                return failure(Self.noOwnKeyReason(in: keys), draft: draft)
            }
            let encrypted = Self.keepingSubject(of: data, in: try await helper.encrypt(data, ownKey.fingerprint))
            remember(draft)
            log.info("draft: encrypted to the own key, \(encrypted.count) bytes")
            return MEMessageEncodingResult(
                encodedMessage: MEEncodedOutgoingMessage(rawData: encrypted, isSigned: false, isEncrypted: true),
                signingError: nil, encryptionError: nil)
        } catch {
            return failure(error.localizedDescription, draft: draft)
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

    private func failure(_ reason: String, draft: Identity) -> MEMessageEncodingResult {
        log.error("draft: not saved: \(reason, privacy: .private)")
        var text = "This draft was not saved, because it could not be encrypted: \(reason)\n\n"
                 + "The text is still in this window."
        if !isRemembered(draft) { text += " To save it readable for your mail provider, turn off encryption." }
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

// MessageSecurityHandler.swift
// MailGPGExtension

import CryptoKit
import MailKit
import os

private let log = Logger(subsystem: "net.pyxzl.mailgpg", category: "encode")

/// MailKit marks `MEMessageSecurityHandler` main-actor, but calls the encoder
/// and decoder methods it inherits from any thread, several at once. So the
/// type opts out of the protocol's isolation and only the view controllers are
/// main-actor: Swift 6 checks a main-actor method's thread at runtime, and that
/// check would crash Mail on the first message it indexes. State lives behind
/// `cacheLock` and in the thread-safe `DecodeCache`.
nonisolated final class MessageSecurityHandler: NSObject, MEMessageSecurityHandler, @unchecked Sendable {

    static let shared = MessageSecurityHandler(drafts: .shared)

    /// Two caches, deliberately keyed differently — they answer different questions.
    ///
    /// `encodeCache` is keyed by message UUID plus everything that decides the
    /// output (`OutgoingMessage.cacheKey`), because Mail calls encode() up to
    /// three times for the same logical message, and an edited message must not
    /// get the old ciphertext back. Drafts go to `DraftEncryption`. A Send
    /// still runs GPG twice: Mail's first call carries an empty text/plain part
    /// and its second, the one that goes out, the full text, so the two cannot
    /// share a result (MGP-26). Entries hold whole messages with attachments,
    /// and Mail doesn't report every closed compose window (MGP-105), so
    /// `clearUUIDCache` may never run: the limit is what bounds the memory. It
    /// leaves room for several messages sent at once.
    ///
    /// `decodeCache` is keyed by a hash of the message bytes, and only PGP
    /// messages ever reach it — see `decodedMessage` on why detection comes
    /// before hashing. It used to share
    /// the UUID/Message-Id key, which is wrong twice over: those headers are not
    /// unique in practice (a reply carries the original's identifiers around),
    /// and they are attacker-controlled. A collision made Mail render one
    /// message's plaintext in place of another's — silently, and permanently,
    /// because the first entry to land won. Hashing the content cannot collide
    /// across different messages, and when the bytes differ by so much as a
    /// header the worst case is a cache miss and a real decrypt.
    static let encodeCacheLimit = 8
    private var encodeCache = BoundedEntries<MEMessageEncodingResult>(limit: encodeCacheLimit)
    /// Mail calls decodedMessage() from multiple threads concurrently; the
    /// cache also tracks the decodes still running, so those calls share one
    /// GPG decrypt of the same 17 MB message instead of starting one each.
    /// A caller waits at most 60 s, room for a passphrase prompt; `DecodeCache`
    /// explains that bound and the 24-entry one.
    let decodeCache: DecodeCache<MEDecodedMessage>

    /// Serializes access to `encodeCache`.
    private let cacheLock = NSLock()

    /// What decoding and encoding a message ask of the helper app and the
    /// settings. Tests pass their own.
    struct Helper: Sendable {
        /// Leaves its result in `HostAppReachability`.
        var ping: @Sendable () async throws -> Void = { _ = try await GPGService.shared.ping() }
        var decrypt: @Sendable (Data) async throws -> (plaintext: Data, status: SecurityStatus) = {
            try await GPGService.shared.decrypt(data: $0)
        }
        var verify: @Sendable (Data, _ signature: Data) async throws -> SecurityStatus = {
            try await GPGService.shared.verify(data: $0, signature: $1)
        }
        /// The local keyring; asks no server.
        var publicKeys: @Sendable () async throws -> [KeyInfo] = {
            try await GPGService.shared.listPublicKeys()
        }
        var correspondents = GPGService.shared.correspondents
        var secretKeys: @Sendable () async throws -> [KeyInfo] = {
            try await GPGService.shared.listSecretKeys()
        }
        var preferredKey: @Sendable () async -> String? = {
            await GPGService.shared.getDefaultSigningKey()
        }
        var hidesSubject: @Sendable () -> Bool = { GPGService.shared.getProtectSubject() }
        var sign: @Sendable (Data, _ signer: String) async throws -> Data = {
            try await GPGService.shared.sign(data: $0, signerKeyID: $1)
        }
        var encrypt: @Sendable (Data, OutgoingMessage.Recipients) async throws -> Data = {
            try await GPGService.shared.encrypt(
                data: $0, recipientFingerprints: $1.visible, hiddenRecipientFingerprints: $1.hidden)
        }
        var signAndEncrypt: @Sendable (Data, _ signer: String, OutgoingMessage.Recipients) async throws -> Data = {
            try await GPGService.shared.signAndEncrypt(
                data: $0, signerKeyID: $1,
                recipientFingerprints: $2.visible, hiddenRecipientFingerprints: $2.hidden)
        }
    }

    /// Carries a message whose signature could not be checked past the decode
    /// cache, which keeps no errors: opening the message again checks it again.
    private struct Unchecked: Error, @unchecked Sendable {
        let message: MEDecodedMessage?
    }

    private let drafts: DraftEncryption
    private let helper: Helper

    init(drafts: DraftEncryption = DraftEncryption(), helper: Helper = Helper(), decodeTimeout: TimeInterval = 60) {
        decodeCache = DecodeCache(limit: 24, timeout: decodeTimeout)
        self.drafts = drafts
        self.helper = helper
        super.init()
    }

    /// Cache key for a message's content. SHA-256 over the raw bytes: hardware
    /// accelerated, and the only identifier of a message that another message
    /// cannot borrow.
    private nonisolated static func contentKey(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    func cachedEncodeResult(for key: String?) -> MEMessageEncodingResult? {
        guard let key else { return nil }
        cacheLock.lock()
        defer { cacheLock.unlock() }
        return encodeCache[key]
    }

    func storeEncodeResult(_ result: MEMessageEncodingResult, for key: String) {
        cacheLock.lock()
        encodeCache.insert(result, for: key)
        cacheLock.unlock()
    }

    func clearUUIDCache() {
        cacheLock.lock()
        encodeCache.removeAll()
        cacheLock.unlock()
        decodeCache.removeAll()
    }

    /// Decode messages afresh, because a key changed. `GPGService.changeKeys` calls it.
    func clearDecodeCache() {
        decodeCache.invalidate()
    }

    private nonisolated static func logNSError(_ error: NSError, prefix: StaticString) {
        log.error("\(prefix, privacy: .public) domain=\(error.domain, privacy: .public) code=\(error.code)")
    }


    // MARK: - Encoding (outgoing)

    func getEncodingStatus(for message: MEMessage, composeContext: MEComposeContext, completionHandler: @escaping @Sendable (MEOutgoingMessageEncodingStatus) -> Void) {
        let policy = self.offerPolicy(for: message)

        // Only one caller pings, and only if the answer isn't settled. The rest
        // go by the last answer; without one they return optimistic status for
        // now (the banner in the compose panel covers the gap).
        guard HostAppReachability.shared.beginCheckIfNeeded() else {
            completionHandler(Self.encodingStatus(HostAppReachability.shared.availability, policy: policy))
            return
        }

        // The fixed ping() fails fast when the host app is offline (sub-second).
        Task { [helper] in
            try? await helper.ping()
            completionHandler(Self.encodingStatus(HostAppReachability.shared.availability, policy: policy))
        }
    }

    /// Decide what to offer for this message.
    ///
    /// MailKit lets an extension say what it *can* do, never what Mail *will*
    /// do — `composeContext.shouldSign` and `shouldEncrypt` are read-only. Mail
    /// starts both buttons as the user last left them, whatever this answers;
    /// withholding an option greys its button out, which is the only lever over
    /// "don't PGP this". Mail asks again only after a change to the message, so
    /// a button greys out some time after the key lookup ends.
    ///
    /// The rule throughout: withhold on knowledge, never on ignorance. An
    /// earlier version returned "not offered" whenever it lacked information —
    /// before recipients were typed, before the asynchronous key lookup
    /// finished — and the result was an extension that offered nothing at all,
    /// ever. Every branch that cannot decide now offers both and says so in the
    /// log.
    private func offerPolicy(for message: MEMessage) -> OutgoingMessage.Offer {
        let offerBoth = OutgoingMessage.Offer.both

        guard GPGService.shared.getKnownCorrespondentsOnly() else {
            return offerBoth
        }

        let recipients = (message.toAddresses + message.ccAddresses + message.bccAddresses)
            .map(\.bareAddress)
            .filter { !$0.isEmpty }

        guard !recipients.isEmpty else {
            log.info("offer: no recipients yet — offering both")
            return offerBoth
        }

        let offer = Self.offer(to: recipients)
        log.info("offer: recipients=\(recipients.count) canSign=\(offer.canSign) canEncrypt=\(offer.canEncrypt)")
        return offer
    }

    /// The policy for these addresses. It goes by what the last lookup of each
    /// address found, in whichever window: this request names no window, and
    /// Mail doesn't report every closed one (MGP-105). Key lookup is
    /// asynchronous; both are offered until an address's first one ends.
    static func offer(to recipients: [String]) -> OutgoingMessage.Offer {
        let found = ComposeStateStore.shared.lookups(for: recipients)
        return OutgoingMessage.offer(to: recipients, status: found.status, keys: found.keys,
                                     hasEvidence: GPGService.shared.hasPGPEvidence(for:))
    }

    /// Unknown (`nil`) answers optimistically.
    private static func encodingStatus(_ availability: HelperAvailability?,
                                       policy: OutgoingMessage.Offer) -> MEOutgoingMessageEncodingStatus {
        if let error = availability?.error {
            return MEOutgoingMessageEncodingStatus(
                canSign: false, canEncrypt: false, securityError: error, addressesFailingEncryption: [])
        }
        // Don't populate addressesFailingEncryption — that causes Mail to
        // show a popup mid-composition when a recipient's key hasn't loaded yet.
        return MEOutgoingMessageEncodingStatus(
            canSign: policy.canSign, canEncrypt: policy.canEncrypt,
            securityError: nil, addressesFailingEncryption: [])
    }

    func encode(_ message: MEMessage, composeContext: MEComposeContext, completionHandler: @escaping @Sendable (MEMessageEncodingResult) -> Void) {
        switch prepare(message, composeContext: composeContext) {
        case .answer(let result):
            completionHandler(result)
        case .draft(let body, let draft, let sender):
            Task { [drafts] in completionHandler(await drafts.encode(body, draft: draft, sender: sender)) }
        case .secure(let outgoing):
            Task {
                let result: MEMessageEncodingResult
                do {
                    result = try await self.secure(outgoing)
                } catch {
                    let nsError = error as NSError
                    Self.logNSError(nsError, prefix: "encode: failed")
                    result = MEMessageEncodingResult(
                        encodedMessage: nil,
                        signingError: outgoing.shouldSign ? nsError : nil,
                        encryptionError: outgoing.shouldEncrypt ? nsError : nil)
                }
                completionHandler(result)
            }
        }
    }

    /// What `secure` needs of a message to sign or encrypt.
    private struct OutgoingInputs {
        let shouldSign: Bool
        let shouldEncrypt: Bool
        let messageID: String?
        let sender: String
        let visibleAddresses: [String]
        let blindAddresses: [String]
        /// What the compose window's last lookup found per address; nil without a window.
        let lookups: [String: RecipientKeyStatus]?
        let body: Data
    }

    private enum Preparation {
        /// Nothing left to do: Mail gets this result.
        case answer(MEMessageEncodingResult)
        case draft(Data, DraftEncryption.Identity, sender: String)
        case secure(OutgoingInputs)
    }

    /// The checks that need no helper.
    private func prepare(_ message: MEMessage, composeContext: MEComposeContext) -> Preparation {
        let shouldSign    = composeContext.shouldSign
        let shouldEncrypt = composeContext.shouldEncrypt

        log.info("encode called — shouldSign=\(shouldSign) shouldEncrypt=\(shouldEncrypt)")

        let isDraft = DraftEncryption.isDraft { header($0, in: message) }
        let draft = isDraft
            ? DraftEncryption.Identity(context: composeContext.contextID) { header($0, in: message) } : nil
        if let draft, drafts.applies(to: draft, shouldEncrypt: shouldEncrypt) {
            guard let body = message.rawData else {
                log.error("encode: message.rawData is nil — cannot encrypt the draft")
                return .answer(MEMessageEncodingResult(
                    encodedMessage: nil, signingError: nil,
                    encryptionError: OutgoingMessage.missingDataErrors(
                        shouldSign: false, shouldEncrypt: true).encryption))
            }
            let sender = message.fromAddress.bareAddress
            return .draft(body, draft, sender: sender)
        }

        guard shouldSign || shouldEncrypt else {
            // The session header is only for us; left in, it marks plain mail
            // as sent with MailGPG.
            guard header("x-mailgpg-sessionid", in: message) != nil, let raw = message.rawData else {
                log.info("encode: no sign/encrypt requested — passing through unchanged")
                return .answer(MEMessageEncodingResult(encodedMessage: nil, signingError: nil, encryptionError: nil))
            }
            log.info("encode: no sign/encrypt requested — removing the session header only")
            let plain = MEEncodedOutgoingMessage(
                rawData: RawMessage.removingHeader("x-mailgpg-sessionid", from: raw),
                isSigned: false, isEncrypted: false)
            return .answer(MEMessageEncodingResult(encodedMessage: plain, signingError: nil, encryptionError: nil))
        }

        guard let body = message.rawData else {
            log.error("encode: message.rawData is nil — cannot sign/encrypt")
            let errors = OutgoingMessage.missingDataErrors(shouldSign: shouldSign, shouldEncrypt: shouldEncrypt)
            return .answer(MEMessageEncodingResult(
                encodedMessage: nil, signingError: errors.signing, encryptionError: errors.encryption))
        }

        log.info("encode: rawData size=\(body.count) bytes")

        // Nobody but the user reads a draft, so it is not signed.
        if isDraft {
            log.info("encode: draft without encryption — passing through unchanged")
            return .answer(MEMessageEncodingResult(encodedMessage: nil, signingError: nil, encryptionError: nil))
        }

        // `rawString` is the full RFC 2822 form — "Ravi <ravi@example.com>",
        // display name and angle brackets included. Comparing that to a key's
        // bare email never matches when a display name is present. Use the
        // same normalisation the recipient lookup uses.
        let senderEmail  = message.fromAddress.bareAddress
        let visibleAddresses = (message.toAddresses + message.ccAddresses).map(\.bareAddress)
        let blindAddresses = message.bccAddresses.map(\.bareAddress)

        // Only this window's own state: another window's keys are another
        // message's recipients.
        let lookups = shouldEncrypt ? sessionState(for: message)?.recipientKeyStatus : nil

        return .secure(OutgoingInputs(
            shouldSign: shouldSign, shouldEncrypt: shouldEncrypt,
            messageID: header("x-universally-unique-identifier", in: message), sender: senderEmail,
            visibleAddresses: visibleAddresses, blindAddresses: blindAddresses, lookups: lookups, body: body))
    }

    /// The keys to encrypt to, without the user's own, or why there are none.
    ///
    /// A key can change between writing and Send, or before Mail tries a send
    /// again, so what the window's lookup found is checked against the keyring
    /// now; no server is asked. An address whose lookup hasn't ended or failed
    /// keeps that result.
    private func currentRecipients(
        of outgoing: OutgoingInputs) async throws -> Result<OutgoingMessage.Recipients, OutgoingMessage.RecipientProblem> {
        let correspondents = helper.correspondents
        let addresses = Set(outgoing.visibleAddresses + outgoing.blindAddresses).filter { !$0.isEmpty }
        var status = outgoing.lookups
        var fingerprints: [String: String] = [:]
        if status != nil, !addresses.isEmpty {
            let keys = correspondents.localKeys(for: Array(addresses), in: try await helper.publicKeys())
            for address in addresses {
                switch status?[address] {
                case nil, .loading, .lookupFailed: continue
                case .found, .notFound, .keyChanged, .keyRevoked:
                    status?[address] = RecipientKeyStatus(
                        key: keys[address], for: address, pinned: correspondents.pinnedFingerprint(for: address))
                    fingerprints[address] = keys[address]?.fingerprint
                }
            }
        }
        // Split visible from blind recipients. OpenPGP stamps a key ID into the
        // packet for every recipient, and every recipient can read that list —
        // so encrypting to a BCC address the ordinary way tells the whole To
        // line who else received it. Those go in as hidden recipients instead.
        let result = OutgoingMessage.recipients(
            visible: outgoing.visibleAddresses, blind: outgoing.blindAddresses,
            status: status, fingerprints: fingerprints)
        if case .success = result {
            // Also a key imported or verified since the window's lookup.
            for (address, fingerprint) in fingerprints { correspondents.pin(fingerprint: fingerprint, for: address) }
        }
        return result
    }

    /// Signs and encrypts as Mail asked, or answers with the reason it can't.
    private func secure(_ outgoing: OutgoingInputs) async throws -> MEMessageEncodingResult {
        let encodedData: MEEncodedOutgoingMessage

        // Before the cache lookup below: a stored mail must not go out to a key
        // that no longer holds.
        var recipients = OutgoingMessage.Recipients()
        if outgoing.shouldEncrypt {
            switch try await currentRecipients(of: outgoing) {
            case .success(let resolved):
                recipients = resolved
            case .failure(let problem):
                log.error("encode: refusing to encrypt — \(String(describing: problem), privacy: .private)")
                return MEMessageEncodingResult(
                    encodedMessage: nil, signingError: nil, encryptionError: Self.encryptionError(for: problem))
            }
        }

        // Look up the sender's secret key for signing and/or encrypting
        // to the sender's own key (so the sent copy stays readable).
        log.info("encode: fetching secret keys via XPC…")
        let secretKeys = try await helper.secretKeys()
        let usable = secretKeys.filter { $0.isUsable() }
        log.info("encode: \(usable.count) usable key(s) of \(secretKeys.count) total")

        // Signing must use the key that belongs to the From address;
        // OutgoingMessage.signingKey says which of them.
        let preferredFingerprint = await helper.preferredKey()
        let signerKey = OutgoingMessage.signingKey(
            for: outgoing.sender, in: usable, preferred: preferredFingerprint)
        if outgoing.shouldSign && signerKey == nil {
            log.error("encode: no usable secret key found for sender")
            return MEMessageEncodingResult(
                encodedMessage: nil,
                signingError: GPGXPCError.make(
                    .keyNotFound,
                    message: OutgoingMessage.noSigningKeyReason(for: outgoing.sender, in: secretKeys)),
                encryptionError: nil)
        }

        // When encrypting, include a key of ours so the sent copy is
        // decryptable. Without this, Mail's indexer calls decodedMessage on
        // the sent message, decryption fails, and the error triggers a KVO
        // re-entrancy crash in Mail.app.
        if outgoing.shouldEncrypt {
            guard let sentCopyKey = OutgoingMessage.sentCopyKey(
                for: outgoing.sender, in: usable, preferred: preferredFingerprint) else {
                log.error("encode: refusing to encrypt — no own key can encrypt and decrypt")
                return MEMessageEncodingResult(
                    encodedMessage: nil, signingError: nil,
                    encryptionError: OutgoingMessage.noSentCopyKeyError(in: usable))
            }
            recipients.visible.append(sentCopyKey.fingerprint)
            log.info("encode: added own key to encryption recipients")
        }

        // Mail calls encode() more than once per message. The key holds
        // everything that decides the output, so an edited, re-addressed or
        // incomplete copy (MGP-26: a Send's first call has an empty text/plain
        // part) is encoded afresh rather than handed another call's ciphertext.
        // Looked up only now: the user's own keys are part of it.
        let cacheKey = OutgoingMessage.cacheKey(
            messageUUID: outgoing.messageID,
            signer: outgoing.shouldSign ? signerKey?.fingerprint : nil, shouldEncrypt: outgoing.shouldEncrypt,
            hidesSubject: helper.hidesSubject(),
            addresses: outgoing.visibleAddresses + outgoing.blindAddresses.map { "bcc:" + $0 },
            recipients: recipients, rawData: outgoing.body)
        if let cached = self.cachedEncodeResult(for: cacheKey) {
            log.info("encode: cache hit (\(outgoing.body.count) bytes)")
            return cached
        }

        if outgoing.shouldSign, let signerKey {
            log.info("encode: signing with selected sender key")

            if outgoing.shouldEncrypt {
                log.info("encode: sign+encrypt to \(recipients.visible.count) recipient(s), \(recipients.hidden.count) hidden")
                encodedData = MEEncodedOutgoingMessage(
                    rawData: try await helper.signAndEncrypt(outgoing.body, signerKey.fingerprint, recipients),
                    isSigned: true, isEncrypted: true)
                log.info("encode: sign+encrypt succeeded")
            } else {
                encodedData = MEEncodedOutgoingMessage(
                    rawData: try await helper.sign(outgoing.body, signerKey.fingerprint),
                    isSigned: true, isEncrypted: false)
                log.info("encode: sign succeeded")
            }
        } else {
            log.info("encode: encrypt-only to \(recipients.visible.count) recipient(s), \(recipients.hidden.count) hidden")
            encodedData = MEEncodedOutgoingMessage(
                rawData: try await helper.encrypt(outgoing.body, recipients),
                isSigned: false, isEncrypted: true)
            log.info("encode: encrypt succeeded")
        }

        log.info("encode: encoded \(encodedData.rawData.count) bytes")

        // Evidence for next time: these addresses demonstrably accept
        // encrypted mail from us.
        if outgoing.shouldEncrypt {
            for email in Set(outgoing.visibleAddresses + outgoing.blindAddresses) where !email.isEmpty {
                helper.correspondents.recordEncryptedSend(to: email)
            }
        }

        let encodeResult = MEMessageEncodingResult(encodedMessage: encodedData, signingError: nil, encryptionError: nil)

        // Cache both the encode result (so subsequent encode calls for
        // the same message return instantly) and a pre-built decoded
        // message (so decodedMessage() on the encrypted output also
        // returns instantly without a GPG decrypt).
        if let cacheKey {
            self.storeEncodeResult(encodeResult, for: cacheKey)
        }
        // Pre-build the decoded form so Mail's indexer does not decrypt
        // the Sent copy we just produced. Keyed by the hash of the
        // ciphertext, which is exactly the bytes Mail will hand back.
        let status = OutgoingMessage.sentCopyStatus(
            of: outgoing.body, shouldSign: outgoing.shouldSign, shouldEncrypt: outgoing.shouldEncrypt, signerKey: signerKey)
        if let decoded = Self.makeDecodedMessage(data: outgoing.body, status: status,
                                                 wasEncrypted: outgoing.shouldEncrypt) {
            self.decodeCache.store(decoded, for: Self.contentKey(encodedData.rawData))
            log.info("encode: cached decoded form under content hash")
        }

        log.info("encode: calling completionHandler with \(encodedData.rawData.count) bytes")
        return encodeResult
    }

    // MARK: - Session lookup

    /// Finds the ComposeSessionState for an outgoing message by reading the
    /// X-MailGPG-SessionID header that ComposeSessionHandler injects.
    /// Nil without the header: another window's keys are never a substitute.
    /// Uses case-insensitive lookup because Mail normalises header capitalisation.
    private func sessionState(for message: MEMessage) -> ComposeSessionState? {
        guard let idString = header("x-mailgpg-sessionid", in: message),
              let uuid = UUID(uuidString: idString) else { return nil }
        return ComposeStateStore.shared.state(for: uuid)
    }

    private static func encodeError(code: Int, _ description: String) -> NSError {
        NSError(domain: "net.pyxzl.mailgpg", code: code,
                userInfo: [NSLocalizedDescriptionKey: description])
    }

    private static func encryptionError(for problem: OutgoingMessage.RecipientProblem) -> NSError {
        switch problem {
        case .keyChanged(let emails):
            return encodeError(code: 5,
                "The public key for these recipients is not the one used before:\n\(emails.joined(separator: ", "))\n\n"
              + "This is what key substitution looks like. Confirm the new key's "
              + "fingerprint with the recipient through another channel, then mark it "
              + "verified in Manage Keys to accept it.")
        case .keyRevoked(let emails):
            return encodeError(code: 9,
                "The keys of these recipients were revoked:\n\(emails.joined(separator: ", "))\n\n"
              + "Their owner withdrew them, perhaps because they were lost or stolen. Ask for a "
              + "new key, or turn off encryption to send without it.")
        case .lookupFailed(let emails, let reason):
            return encodeError(code: 10,
                "Could not look up the keys for:\n\(emails.joined(separator: ", "))\n\n\(reason)")
        case .missingKeys(let emails):
            return encodeError(code: 3,
                "The following recipients don't have a public key:\n\(emails.joined(separator: ", "))\n\n"
              + "Turn off encryption to send without it, or add the missing keys.")
        case .stillLoading(let emails):
            return encodeError(code: 4,
                "Still looking up keys for:\n\(emails.joined(separator: ", "))\n\nPlease try again in a moment.")
        case .noComposeState:
            return encodeError(code: 7,
                "MailGPG cannot tell which keys this message was meant for, because its compose "
              + "window is gone. Open the message as a draft and send it from there, or turn off "
              + "encryption.")
        }
    }

    /// Case-insensitive header lookup.
    /// Mail normalises header key capitalisation (RFC 2822 keys are case-insensitive),
    /// so direct dictionary access by the original key name is unreliable.
    private func header(_ name: String, in message: MEMessage) -> String? {
        guard let headers = message.headers else { return nil }
        guard let key = headers.keys.first(where: { $0.lowercased() == name }) else { return nil }
        return headers[key]?.first
    }

    // MARK: - Decoding (incoming)

    /// Records an encrypted draft among those to keep encrypted.
    func noteDraft(_ data: Data) {
        guard DraftEncryption.isDraft(header: { Self.headerValue($0, in: data) }) else { return }
        drafts.remember(DraftEncryption.Identity { Self.headerValue($0, in: data) })
    }

    /// The first value of header `name`, unfolded.
    private nonisolated static func headerValue(_ name: String, in data: Data) -> String? {
        RawMessage.headerValues(name, in: data).first
    }

    func decodedMessage(forMessageData data: Data) -> MEDecodedMessage? {
        // Detection runs BEFORE hashing, and that order matters. Nearly every
        // message Mail hands us is ordinary plaintext it is indexing; hashing
        // each one in full to look it up in a cache it will never be in costs
        // real CPU on a large mailbox, and a negative cache to avoid the rescan
        // would then grow one entry per message, forever. Detection is a header
        // scan plus two byte searches, so non-PGP mail leaves here having paid
        // almost nothing and having stored nothing.
        //
        // Quick pre-check: only process messages that look like PGP content.
        // Returning nil for everything else tells Mail "not my message" and avoids:
        //   - unnecessary XPC round-trips for plaintext mail
        //   - calling gpg --decrypt on multipart/signed mails we just sent, which
        //     would produce a spurious "decryption failed" banner in Sent
        let content = RawMessage.pgpContent(of: data)

        log.debug("decodedMessage: \(data.count) bytes — encrypted=\(content.isEncrypted) signed=\(content.isSigned)")

        guard content.isEncrypted || content.isSigned else {
            log.debug("decodedMessage: not encrypted or signed — returning nil")
            return nil
        }

        // This message carries PGP, so its sender can handle PGP. Remember that:
        // it is the signal that decides whether we offer signing and encryption
        // when writing back to them.
        if let from = Self.headerValue("from", in: data) {
            let sender = IncomingMessage.fromAddress(inHeaderValue: from)
            if !sender.isEmpty { GPGService.shared.recordPGPReceived(from: sender) }
        }

        if content.isEncrypted { noteDraft(data) }

        // Only PGP messages get hashed and cached. The key is the content
        // itself; header-derived keys collide — see the note on decodeCache.
        let cacheKey = Self.contentKey(data)

        // MailKit requires this method to be synchronous, but our GPG calls are
        // async. `decodeCache` bridges the two: a detached Task does the work and
        // this thread waits, on the decode of the same content already running if
        // there is one. Mail's indexer often calls decodedMessage 10+ times for
        // the same message; once a result is cached, those return instantly.
        let helper = helper
        do {
            return try decodeCache.decode(key: cacheKey) {
                try await Self.decode(data, isEncrypted: content.isEncrypted, helper: helper)
            }
        } catch let unchecked as Unchecked {
            return unchecked.message
        } catch is DecodeCache<MEDecodedMessage>.TimedOut {
            // Mail serializes decode requests, so a stuck operation (a wedged XPC
            // call, gpg waiting on a pinentry that cannot be shown) must not hold
            // up every message behind it. The decode carries on, and its result
            // is cached for the next look.
            log.error("decodedMessage: timed out, the decode continues")
            return Self.undecrypted(data, reason: IncomingMessage.decryptionPendingReason)
        } catch {
            Self.logNSError(error as NSError, prefix: "decodedMessage: decrypt error")
            return Self.undecrypted(data, reason: IncomingMessage.failureReason(error))
        }
    }

    /// The message for Mail; throws `Unchecked` with it when its signature could not be checked.
    private nonisolated static func decode(_ data: Data, isEncrypted: Bool,
                                           helper: Helper) async throws -> MEDecodedMessage? {
        let (message, status) = isEncrypted
            ? try await decrypt(data, helper: helper) : try await verify(data, helper: helper)
        if case .signatureUnchecked = status { throw Unchecked(message: message) }
        return message
    }

    /// An encrypted message, also one signed on the outside, that could not be
    /// decrypted: the reason in place of the ciphertext. Returned but never
    /// cached, so opening the message again tries again, e.g. after a cancelled
    /// passphrase prompt. Nil, so Mail shows the message as it is, when it has
    /// anything readable besides or, like signed text, was never encrypted.
    nonisolated static func undecrypted(_ data: Data, reason: String) -> MEDecodedMessage? {
        guard RawMessage.holdsOnlyCiphertext(data) else { return nil }
        return makeDecodedMessage(data: IncomingMessage.undecryptedMessage(data, reason: reason),
                                  status: .decryptionFailed(reason: reason))
    }

    /// Signed: extract the signed data and detached signature, then call
    /// gpg --verify to check the signature. When the signed entity is itself
    /// multipart/encrypted, it is decrypted too; throws when that fails.
    private nonisolated static func verify(_ data: Data,
                                           helper: Helper) async throws -> (MEDecodedMessage?, SecurityStatus) {
        guard let (signedData, signatureData) = RawMessage.signedParts(of: data) else {
            log.error("decodedMessage: could not extract signed parts from multipart/signed")
            return (nil, .plain)
        }
        log.debug("decodedMessage: verifying signature (\(signedData.count) data bytes, \(signatureData.count) sig bytes)")
        let rawStatus = await signatureStatus(signed: signedData, signature: signatureData, helper: helper)
        log.debug("decodedMessage: verify completed")

        // Encrypted inside signed: the signature covers the ciphertext, and
        // the message is the plaintext. When decryption fails, the error goes
        // to `decodedMessage`, which shows the reason whatever the signature
        // says: without the plaintext there is nothing it vouches for.
        if RawMessage.isMIMEEncrypted(signedData) {
            let (plaintext, decryptStatus) = try await helper.decrypt(
                RawMessage.replacingBody(of: data, with: signedData))
            log.debug("decodedMessage: decrypted the encrypted entity inside the signature")
            let combined = SecurityStatus.nested(decryption: decryptStatus, signature: rawStatus)
            let status = IncomingMessage.checkSignerMatchesSender(combined, messageData: data)
            return (makeDecodedMessage(data: plaintext, status: status, wasEncrypted: decryptStatus.isDecrypted,
                                       banner: banner(outer: data, plaintext: plaintext)), status)
        }
        let status = IncomingMessage.checkSignerMatchesSender(rawStatus, messageData: data)
        return (makeDecodedMessage(
            data: IncomingMessage.displayedMessage(data, signedEntity: signedData, status: status),
            status: status), status)
    }

    /// gpg --verify of a detached signature. A signature gpg rejects is
    /// `.signatureInvalid`; an error means it was not checked.
    private nonisolated static func signatureStatus(signed: Data, signature: Data,
                                                    helper: Helper) async -> SecurityStatus {
        do {
            return try await helper.verify(signed, signature)
        } catch {
            logNSError(error as NSError, prefix: "decodedMessage: verify error")
            return .signatureUnchecked(reason: IncomingMessage.failureReason(error))
        }
    }

    /// Encrypted (possibly also signed): decrypt.
    private nonisolated static func decrypt(_ data: Data,
                                            helper: Helper) async throws -> (MEDecodedMessage?, SecurityStatus) {
        let (plaintext, decryptStatus) = try await helper.decrypt(data)
        log.debug("decodedMessage: decrypt succeeded")
        var rawStatus = decryptStatus
        var signedEntity: Data?
        // Signed inside encrypted (mutt, KMail): the decrypted entity is
        // multipart/signed, and its signature is not one gpg --decrypt
        // sees. Without verifying it the message read "encrypted, no
        // signer" with a signature.asc attachment.
        // Also when the embedded signature failed: Mail must not get the
        // signature part of a message marked encrypted (`displayedMessage`).
        if decryptStatus.isDecrypted,
           let (signedData, signatureData) = RawMessage.signedParts(of: plaintext) {
            let signature = await signatureStatus(signed: signedData, signature: signatureData, helper: helper)
            log.debug("decodedMessage: verify of the signed entity inside the encryption completed")
            rawStatus = .nested(decryption: decryptStatus, signature: signature)
            signedEntity = signedData
        }
        // Check against the envelope's From — that is the address
        // Mail displays, and therefore the claim being made.
        let status = IncomingMessage.checkSignerMatchesSender(rawStatus, messageData: data)
        let displayed = signedEntity.map {
            IncomingMessage.displayedMessage(plaintext, signedEntity: $0, status: status,
                                             wasEncrypted: decryptStatus.isDecrypted)
        }
        // Our own drafts are never signed. A signed message with a draft's header
        // is somebody else's and keeps its status, and so is one with unencrypted
        // text besides, which keeps its banner.
        if case .encrypted(let signers) = status, signers.isEmpty, !RawMessage.hasTextBesideCiphertext(data),
           DraftEncryption.isDraft(header: { headerValue($0, in: data) }) {
            return (DraftEncryption.decoded(plaintext), status)
        }
        return (makeDecodedMessage(data: displayed ?? plaintext, status: status,
                                   wasEncrypted: decryptStatus.isDecrypted,
                                   banner: banner(outer: data, plaintext: plaintext,
                                                  signedEntity: signedEntity)), status)
    }

    /// What stands in for a hidden subject: "..." from Memory Hole clients and
    /// ours, "[...]" from RFC 9788 ones such as Delta Chat.
    private nonisolated static let subjectPlaceholders: Set = ["...", "[...]"]

    /// What the reader must know besides the decrypted mail; Mail shows one
    /// banner per message. The notice about left-out text comes first: the sender
    /// chose the subject, and a long one must not push the notice out of sight.
    private nonisolated static func banner(outer: Data, plaintext: Data,
                                           signedEntity: Data? = nil) -> MEDecodedMessageBanner? {
        // Without the text itself: under the mail's lock it would look encrypted.
        let notice = RawMessage.hasTextBesideCiphertext(outer)
            ? "This mail also has unencrypted text that isn't shown. See View > Message > Raw Source." : nil
        let subject = protectedSubject(outer: outer, plaintext: plaintext, signedEntity: signedEntity)
            .map { "🔒 Subject: \($0)" }
        let facts = [notice, subject].compactMap { $0 }
        guard !facts.isEmpty else { return nil }
        return MEDecodedMessageBanner(title: facts.joined(separator: "\n"), primaryActionTitle: "", dismissable: false)
    }

    /// Protected subject: the decrypted message's real one when the outer
    /// subject is a placeholder. Any other outer subject gives none: a mailing
    /// list's prefix would show the banner on every mail.
    ///
    /// In a mail signed first, then encrypted, the subject of `signedEntity` wins:
    /// RFC 9788 takes protected headers from the Cryptographic Payload, the part
    /// inside all signature and encryption layers. The signature doesn't cover the
    /// multipart/signed headers around it, so theirs is only the fallback.
    private nonisolated static func protectedSubject(outer: Data, plaintext: Data,
                                                     signedEntity: Data?) -> String? {
        guard let inner = signedEntity.flatMap({ headerValue("subject", in: $0) })
                ?? headerValue("subject", in: plaintext),
              let outerSubject = headerValue("subject", in: outer),
              subjectPlaceholders.contains(outerSubject), inner != outerSubject else { return nil }
        return IncomingMessage.decodeMIMEWords(inner)
    }

    /// - Parameter wasEncrypted: `true` when returning decrypted plaintext,
    ///   so `MEMessageSecurityInformation.isEncrypted` is set correctly even
    ///   when the status isn't `.encrypted` (e.g. `.signed` after decrypt).
    static nonisolated func makeDecodedMessage(data: Data, status: SecurityStatus, wasEncrypted: Bool = false, banner: MEDecodedMessageBanner? = nil) -> MEDecodedMessage? {
        // Mail returns the signers, or this message context, to show the details.
        let context = try? JSONEncoder().encode(status)
        let meSigners: [MEMessageSigner] = {
            switch status {
            case .signed(let signers), .encrypted(let signers):
                return signers.map {
                    MEMessageSigner(emailAddresses: [MEEmailAddress(rawString: $0.email)], signatureLabel: $0.keyID, context: context)
                }
            default: return []
            }
        }()

        let isEncrypted: Bool = {
            if case .encrypted = status { return true }
            return wasEncrypted
        }()

        let securityInfo = MEMessageSecurityInformation(
            signers: meSigners,
            isEncrypted: isEncrypted,
            signingError: {
                switch status {
                case .signatureInvalid(let r, _), .signatureUnchecked(let r), .signatureUnsupported(let r, _):
                    return NSError(domain: "MailGPG", code: 1, userInfo: [NSLocalizedDescriptionKey: r])
                default: return nil
                }
            }(),
            encryptionError: { if case .decryptionFailed(let r) = status { return NSError(domain: "MailGPG", code: 2, userInfo: [NSLocalizedDescriptionKey: r]) }; return nil }()
        )

        if let banner {
            return MEDecodedMessage(data: data, securityInformation: securityInfo, context: context, banner: banner)
        }
        return MEDecodedMessage(data: data, securityInformation: securityInfo, context: context)
    }

    // MARK: - UI

    @MainActor
    func extensionViewController(signers messageSigners: [MEMessageSigner]) -> MEExtensionViewController? {
        // Try to decode the full status from the context Data attached to each signer.
        // (We encode SecurityStatus as JSON context in makeDecodedMessage.)
        if let context = messageSigners.first?.context,
           let status = try? JSONDecoder().decode(SecurityStatus.self, from: context) {
            return SecurityDetailViewController(status: status)
        }
        // Fallback: build a .signed status from the signer labels MailKit provides.
        // A label is only a key ID, so the sheet shows no fingerprint for it.
        let signers = messageSigners.compactMap { s -> Signer? in
            guard let email = s.emailAddresses.first?.rawString else { return nil }
            return Signer(email: email, fingerprint: s.label, trustLevel: .unknown)
        }
        return SecurityDetailViewController(status: .signed(signers: signers))
    }

    @MainActor
    func extensionViewController(messageContext context: Data) -> MEExtensionViewController? {
        guard let status = try? JSONDecoder().decode(SecurityStatus.self, from: context) else {
            return SecurityDetailViewController(status: .plain)
        }
        return SecurityDetailViewController(status: status)
    }

    @MainActor
    func primaryActionClicked(forMessageContext context: Data, completionHandler: @escaping (MEExtensionViewController?) -> Void) {
        completionHandler(extensionViewController(messageContext: context))
    }
}

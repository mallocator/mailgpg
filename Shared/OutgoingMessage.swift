// OutgoingMessage.swift
// Shared — add to both MailGPG and MailGPGExtension targets

import CryptoKit
import Foundation

nonisolated enum RecipientKeyStatus: Equatable {
    case found
    case notFound
    /// A key exists, but it is not the one last used for this address.
    case keyChanged
    /// The key last used for this address was revoked, and no other was found.
    case keyRevoked
    case loading
    /// GnuPG or the helper failed, for this reason: whether there is a key is not known.
    case lookupFailed(String)

    /// What the key found for `address` means for a send. Encryption runs with
    /// `--trust-model always`, so gpg encrypts to whatever key turns up for an
    /// address, also one that replaced the key used last week.
    init(key: KeyInfo?, for address: String, pinned: String?) {
        guard let key else { self = .notFound; return }
        if key.isRevoked {
            self = .keyRevoked
        } else {
            self = key.replacesPin(pinned, for: address) ? .keyChanged : .found
        }
    }
}

/// The decisions `encode()` makes before it calls GPG: whom to encrypt to and
/// whether an earlier result still fits the message.
///
/// Lives in `Shared` so it can be tested; the extension's own sources are not
/// compiled into `MailGPGTests`.
nonisolated enum OutgoingMessage {

    struct Recipients: Equatable {
        var visible: [String] = []
        /// Bcc recipients, encrypted to as hidden recipients so the To line
        /// cannot read who else received the message.
        var hidden: [String] = []
    }

    enum RecipientProblem: Error, Equatable {
        /// No compose window state for this message: Send Later, a closed
        /// window, or a message without its session header.
        case noComposeState
        case keyChanged([String])
        case keyRevoked([String])
        /// With the reason of the first.
        case lookupFailed([String], reason: String)
        case missingKeys([String])
        /// The recipient annotation has not finished, or not yet run, for
        /// these addresses.
        case stillLoading([String])
    }

    /// The errors for a message Mail handed over without its data while
    /// signing or encryption is on. Returning no message and no error tells
    /// Mail there is nothing to do, and it sends the plaintext.
    static func missingDataErrors(shouldSign: Bool, shouldEncrypt: Bool) -> (signing: NSError?, encryption: NSError?) {
        let error = NSError(domain: "net.pyxzl.mailgpg", code: 6, userInfo: [NSLocalizedDescriptionKey:
            "Mail did not hand over the message to sign or encrypt. Try sending it again."])
        return (shouldSign ? error : nil, shouldEncrypt ? error : nil)
    }

    struct Offer: Equatable {
        var canSign: Bool
        var canEncrypt: Bool
        static let both = Offer(canSign: true, canEncrypt: true)
    }

    /// What to offer under "Only offer PGP to known correspondents": signing
    /// when every recipient has evidence of PGP use, encryption when every one
    /// also has a key. Evidence is what `hasEvidence` recorded (mail received
    /// with PGP, an earlier encrypted send, a WKD key) or a key whose user ID
    /// you verified yourself; a key a lookup fetched from a keyserver is not.
    ///
    /// Withholds on knowledge, never on ignorance: while a recipient's key
    /// lookup still runs, both are offered.
    static func offer(to recipients: [String], status: [String: RecipientKeyStatus],
                      keys: [String: KeyInfo], hasEvidence: (String) -> Bool) -> Offer {
        guard recipients.allSatisfy({ status[$0] != nil && status[$0] != .loading }) else { return .both }
        let known = recipients.allSatisfy { hasEvidence($0) || keys[$0]?.isPGPEvidence(for: $0) == true }
        let haveKeys = recipients.allSatisfy { status[$0] == .found }
        return Offer(canSign: known, canEncrypt: known && haveKeys)
    }

    /// The fingerprints to encrypt to: one for every To, Cc and Bcc address,
    /// or the reason there is not.
    ///
    /// Every address needs a key that the compose window resolved for it.
    /// An address with no status entry was added after the last annotation
    /// run; letting it through encrypted the message without that person's
    /// key. Without compose state there is nothing to go by, and guessing at
    /// another window's keys is how a message gets encrypted to strangers.
    static func recipients(visible: [String], blind: [String],
                           status: [String: RecipientKeyStatus]?,
                           fingerprints: [String: String]) -> Result<Recipients, RecipientProblem> {
        let visible = unique(visible.filter { !$0.isEmpty })
        let blind = unique(blind.filter { !$0.isEmpty && !visible.contains($0) })
        let all = visible + blind
        guard !all.isEmpty else { return .success(Recipients()) }
        guard let status else { return .failure(.noComposeState) }

        let revoked = all.filter { status[$0] == .keyRevoked }
        if !revoked.isEmpty { return .failure(.keyRevoked(revoked)) }
        let changed = all.filter { status[$0] == .keyChanged }
        if !changed.isEmpty { return .failure(.keyChanged(changed)) }
        let failed = all.compactMap { email in
            if case .lookupFailed(let reason) = status[email] { (email: email, reason: reason) } else { nil }
        }
        if let first = failed.first { return .failure(.lookupFailed(failed.map(\.email), reason: first.reason)) }
        let missing = all.filter {
            status[$0] == .notFound || (status[$0] == .found && fingerprints[$0] == nil)
        }
        if !missing.isEmpty { return .failure(.missingKeys(missing)) }
        let loading = all.filter { status[$0] == nil || status[$0] == .loading }
        if !loading.isEmpty { return .failure(.stillLoading(loading)) }

        let visibleFingerprints = unique(visible.compactMap { fingerprints[$0] })
        // A key carrying several UIDs can serve both a visible and a blind
        // address; keeping it visible is correct, so drop the duplicate.
        let hiddenFingerprints = unique(blind.compactMap { fingerprints[$0] })
            .filter { !visibleFingerprints.contains($0) }
        return .success(Recipients(visible: visibleFingerprints, hidden: hiddenFingerprints))
    }

    /// Headers that change between Mail's encode calls for one message
    /// without changing what it says.
    private static let volatileHeaders: Set<String> = ["date", "message-id", "x-universally-unique-identifier"]

    /// Key for the encode cache, or nil when the message cannot be cached.
    ///
    /// The message UUID alone made a failed send that the user then edited,
    /// re-addressed or switched to unencrypted go out as the old ciphertext.
    /// Everything that decides the output is in the key: the fingerprint that
    /// signs (nil for unsigned mail), whether to encrypt, "Hide subject line"
    /// (which only encrypted mail follows), the addresses (Bcc is not in the
    /// headers), the fingerprints encrypted to, the Sent copy's among them, and
    /// the message itself, minus the headers that differ between Mail's calls.
    static func cacheKey(messageUUID: String?, signer: String?, shouldEncrypt: Bool, hidesSubject: Bool,
                         addresses: [String], recipients: Recipients, rawData: Data) -> String? {
        guard let messageUUID else { return nil }
        return [
            messageUUID,
            "sign=\(signer ?? "")", "encrypt=\(shouldEncrypt)", "hideSubject=\(shouldEncrypt && hidesSubject)",
            addresses.sorted().joined(separator: ","),
            recipients.visible.sorted().joined(separator: ","),
            recipients.hidden.sorted().joined(separator: ","),
            contentDigest(rawData),
        ].joined(separator: "|")
    }

    /// SHA-256 over the message without its volatile headers.
    static func contentDigest(_ data: Data) -> String {
        var hasher = SHA256()
        guard let end = RawMessage.endOfHeaders(in: data) else {
            hasher.update(data: data)
            return hasher.finalize().map { String(format: "%02x", $0) }.joined()
        }
        // Lenient: only used for hashing, so a stray byte only needs to hash
        // the same way each time.
        // swiftlint:disable:next optional_data_string_conversion
        let block = String(decoding: data[..<end.lowerBound], as: UTF8.self)
        var keep = true
        for line in block.split(omittingEmptySubsequences: false, whereSeparator: { $0 == "\n" || $0 == "\r\n" }) {
            if line.first != " " && line.first != "\t" {
                let name = line.prefix { $0 != ":" }.trimmingCharacters(in: .whitespaces).lowercased()
                keep = !volatileHeaders.contains(name) && !name.hasPrefix("x-apple-")
            }
            if keep { hasher.update(data: Data((line + "\n").utf8)) }
        }
        hasher.update(data: Data("\n".utf8))
        hasher.update(data: data[end.upperBound...])
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    /// Which of the secret `keys` a mail from `sender` is also encrypted to, so
    /// its Sent copy stays readable; a draft is encrypted to it alone. nil when
    /// none of them can encrypt and decrypt.
    ///
    /// gpg refuses the whole message when one recipient key cannot encrypt, so
    /// a signing key without a usable encryption subkey is passed over: for
    /// another key carrying the From address, one that signs before one that
    /// can only encrypt, else for any other of the user's keys. So is a key whose
    /// encryption subkey has no secret half here: gpg encrypts to it, and nobody
    /// could read the result on this Mac.
    static func sentCopyKey(for sender: String, in keys: [KeyInfo], preferred: String?,
                            at date: Date = Date()) -> KeyInfo? {
        let encrypting = keys.filter { $0.isUsable(at: date) && $0.canEncrypt && $0.canDecrypt }
        return signingKey(for: sender, in: encrypting, preferred: preferred, at: date)
            ?? preferredOrNewest(encrypting.filter { $0.emails.contains(sender) }, preferred: preferred)
            ?? encrypting.first
    }

    /// Whether `sentCopyKey` finds none of the secret `keys` only because the
    /// secret half of an encryption subkey is not on this Mac.
    static func lacksSecretHalf(in keys: [KeyInfo], at date: Date = Date()) -> Bool {
        let encrypting = keys.filter { $0.isUsable(at: date) && $0.canEncrypt }
        return !encrypting.isEmpty && !encrypting.contains(where: \.canDecrypt)
    }

    /// The error for an encrypted mail when `sentCopyKey` finds no key in `keys`.
    static func noSentCopyKeyError(in keys: [KeyInfo], at date: Date = Date()) -> NSError {
        let text = lacksSecretHalf(in: keys, at: date)
            ? "The secret half of your encryption subkey is not on this Mac, so you could not read the Sent copy "
            + "of this message here. Import it with gpg, or turn off encryption."
            : "None of your own keys can encrypt, so you could not read the Sent copy of this message. "
            + "Add an encryption subkey to your key or renew an expired one, or turn off encryption."
        return NSError(domain: "net.pyxzl.mailgpg", code: 8, userInfo: [NSLocalizedDescriptionKey: text])
    }

    /// Which of the secret `keys` signs mail from `sender`.
    ///
    /// Only a usable key carrying the From address qualifies, and only one gpg
    /// can sign with, also when it is the preferred one. Falling back to
    /// whatever key is first in the keyring would sign outgoing mail with an
    /// unrelated identity, silently.
    ///
    /// Among the keys that do carry the address, the `preferred` fingerprint
    /// (the one chosen in Key Management) wins. It is deliberately only a
    /// tie-break within the matching keys: honouring it for an address it does
    /// not cover would be the identity bug again, wearing a preference as a
    /// disguise.
    ///
    /// Otherwise the most recently created match wins. Several keys can carry
    /// one address (an old one you stopped using beside your current one) and
    /// GPG lists them in no dependable order.
    static func signingKey(for sender: String, in keys: [KeyInfo], preferred: String?,
                           at date: Date = Date()) -> KeyInfo? {
        preferredOrNewest(keys.filter {
            $0.signingProblem(at: date) == nil && $0.emails.contains(sender)
        }, preferred: preferred)
    }

    private static func preferredOrNewest(_ keys: [KeyInfo], preferred: String?) -> KeyInfo? {
        keys.first { $0.fingerprint == preferred }
            ?? keys.max { ($0.createdAt ?? .distantPast) < ($1.createdAt ?? .distantPast) }
    }

    /// Why `signingKey` finds none of the secret `keys` for `sender`, in words
    /// for the compose panel and the send's error.
    ///
    /// gpg marks every user ID of an expired or revoked key the same way, so
    /// such a key has no `emails`; only its first address, `email`, is left to
    /// recognise it by. Reached at another address it gets the general reason.
    static func noSigningKeyReason(for sender: String, in keys: [KeyInfo], at date: Date = Date()) -> String {
        if sender.isEmpty { return "The message has no From address." }
        let live = keys.filter { $0.isUsable(at: date) && $0.emails.contains(sender) }
        if live.contains(where: { $0.signing == .expired }) {
            return "The signing subkey of your key for \(sender) has expired."
        }
        let unusable = keys.filter {
            !$0.isUsable(at: date) && ($0.emails.contains(sender) || $0.email.lowercased() == sender)
        }
        // An expired key can be renewed, a revoked one can't: name the one to act on.
        if unusable.contains(where: { !$0.isRevoked }) { return "Your key for \(sender) has expired." }
        if live.contains(where: { $0.signing == .missing }) {
            return "Your key for \(sender) has no signing subkey usable on this Mac."
        }
        if !unusable.isEmpty { return "Your key for \(sender) was revoked." }
        return "No usable secret key for \(sender)."
    }

    /// The status cached for the Sent copy of `message`: what decoding the
    /// encoded mail reports, without running gpg. `signerKey` is looked up for
    /// every mail, signed or not, so it names a signer only when `shouldSign`.
    /// Trust goes through the same sender check as a received mail.
    static func sentCopyStatus(of message: Data, shouldSign: Bool, shouldEncrypt: Bool,
                               signerKey: KeyInfo?) -> SecurityStatus {
        let signer = (shouldSign ? signerKey : nil).map {
            Signer(email: $0.email, fingerprint: $0.fingerprint,
                   trustLevel: $0.validity, emails: $0.emails, addressValidity: $0.addressValidity)
        }
        let signers = signer.map { [$0] } ?? []
        return IncomingMessage.checkSignerMatchesSender(
            shouldEncrypt ? .encrypted(signers: signers) : .signed(signers: signers), messageData: message)
    }

    private static func unique(_ values: [String]) -> [String] {
        var seen = Set<String>()
        return values.filter { seen.insert($0).inserted }
    }
}

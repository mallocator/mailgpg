// KeyInfo.swift
// Shared — add to both MailGPG and MailGPGExtension targets

import Foundation

/// Metadata about a single GPG key (public or secret).
///
/// `Codable` so it can be JSON-encoded and sent as `Data` over XPC.
/// `Identifiable` so SwiftUI lists can use it directly.
struct KeyInfo: Codable, Identifiable, Equatable {
    /// Full 40-character hex fingerprint — the stable, unique identifier.
    let fingerprint: String

    /// Last 8 hex characters of the fingerprint. Shown in the UI.
    let keyID: String

    /// The address shown for this key — the first user ID GPG lists.
    let email: String

    /// Every address on the key, as written: what verifying it vouches for.
    /// `emails` leaves out those of an expired key and those that can't be
    /// matched. Revoked ones are in here only when the key has no others.
    var addresses: [String] = []

    /// Human-readable name from the key's User ID packet.
    let name: String

    /// Owner-trust level (field 8): how much GPG trusts this key owner to certify others.
    let trustLevel: TrustLevel

    /// Calculated validity (field 1): whether this key is considered valid based on
    /// local signatures (`lsign`) and web-of-trust calculations. This is the best
    /// validity of any of its user IDs, so it says nothing about a given address:
    /// use `isTrusted(for:)` for that.
    let validity: TrustLevel

    /// Whether a secret (private) key is available for this fingerprint.
    /// `true` means we can sign or decrypt with this key.
    let hasSecretKey: Bool

    /// Expiry date, or `nil` if the key never expires.
    let expiresAt: Date?

    /// When the key was created. Used to pick the newest key when several
    /// carry the same address — an old key you no longer use should not win a
    /// coin toss against your current one.
    let createdAt: Date?

    /// Whether this key has been revoked by its owner.
    /// A revoked key must not be used for encryption or signing.
    let isRevoked: Bool
    /// Every non-revoked address on this key, lowercased.
    ///
    /// A key routinely carries several user IDs: a work address, a personal
    /// one, an old one. Matching only `email` matched the one GPG lists first,
    /// the primary user ID, so a correspondent reached at any other address on
    /// their own key looked like they had no key.
    var emails: [String] = []

    /// The revoked addresses, as written. Only the search in Manage Keys uses
    /// them, so a key can be found by an address its owner retired.
    var revokedAddresses: [String] = []

    /// Calculated validity of the user ID carrying each address in `emails`.
    ///
    /// Each user ID is certified on its own. A key lsigned for one address
    /// shows full validity, and a user ID its owner adds later for someone
    /// else's address stays unverified on that key.
    var addressValidity: [String: TrustLevel] = [:]

    /// True when this key was found through Web Key Directory — served over
    /// HTTPS from the recipient's own mail domain, at a path derived from their
    /// address. That means whoever runs their mail publishes this key for this
    /// address today, which is a live statement about the address rather than
    /// something a stranger uploaded once and nobody ever removed.
    var viaWKD: Bool = false

    /// Whether the key has a usable encryption subkey (`E` in the key's
    /// capabilities). A key whose encryption subkey expired or was revoked
    /// still lists, but gpg refuses to encrypt to it. False too for a key
    /// disabled in gpg, which `--trust-model always` would encrypt to.
    var canEncrypt: Bool = true

    /// Whether this Mac, or a smartcard, holds the secret half of the subkey
    /// gpg encrypts to with this key. gpg encrypts to it without one too.
    /// Means nothing for a key from a public listing.
    var canDecrypt: Bool = true

    /// Whether a secret key can make signatures.
    enum Signing: String, Codable {
        case available
        /// Its signing subkey expired; the key as a whole did not.
        case expired
        /// No signing subkey, a revoked one, or its secret half is not on this Mac.
        case missing
    }

    /// Whether gpg can sign with this key. A key whose signing subkey expired
    /// still lists as valid, but gpg refuses to sign with it. Means nothing for
    /// a key from a public listing.
    var signing: Signing = .available

    /// Whether the user ID carrying `address` has been verified (full or ultimate validity).
    func isTrusted(for address: String) -> Bool {
        let level = addressValidity[address.lowercased()]
        return level == .full || level == .ultimate
    }

    /// Addresses you verified yourself: their user ID carries a local signature
    /// (`lsign`, what Manage Keys makes) or a certification by one of your own
    /// keys. Full validity alone doesn't say that, since a trusted introducer's
    /// certification gives it too. gpg drops local signatures on import, so
    /// each one was made on this Mac. Only signatures gpg checked good count.
    /// Filled only by listings run with `--with-sig-check`.
    var locallyVerified: Set<String> = []

    /// Whether holding this key shows that `address` uses PGP, for the "Only
    /// offer PGP to known correspondents" policy: only when you verified its
    /// user ID yourself. Being in the keyring doesn't count, since a recipient
    /// lookup imports keys fetched from keyservers, and those are no evidence.
    func isPGPEvidence(for address: String) -> Bool { locallyVerified.contains(address.lowercased()) }

    /// The validity of the least verified address on this key: what the key
    /// list and key page show. A key lsigned before its owner added an address
    /// is not verified for that address. A key without addresses has its own.
    var weakestValidity: TrustLevel {
        emails.map { addressValidity[$0] ?? .unknown }.min() ?? validity
    }

    /// Whether you verified every address on this key yourself: what the key
    /// page shows, and what offers PGP to them under the offer policy.
    var isVerified: Bool { !emails.isEmpty && emails.allSatisfy(locallyVerified.contains) }

    /// Whether using this key for `address` would silently replace `pinned`,
    /// the fingerprint used for it before. Verifying the user ID for that
    /// address is the deliberate act that accepts a replacement.
    func replacesPin(_ pinned: String?, for address: String) -> Bool {
        guard let pinned, pinned != fingerprint else { return false }
        return !isTrusted(for: address)
    }

    /// Whether this key can still be used at `date`: not revoked and not expired.
    func isUsable(at date: Date = Date()) -> Bool {
        !isRevoked && (expiresAt.map { $0 > date } ?? true)
    }

    /// Why MailGPG never signs mail with this secret key at `date`, in words for
    /// Manage Keys. nil when it can: then `signingKey` may choose it.
    func signingProblem(at date: Date = Date()) -> String? {
        if isRevoked { return "revoked" }
        if !isUsable(at: date) { return "expired" }
        switch signing {
        case .expired: return "signing subkey expired"
        case .missing: return "no signing subkey usable on this Mac"
        // Every user ID is revoked, or none holds an address mail can match.
        case .available: return emails.isEmpty ? "no usable address" : nil
        }
    }

    // `Identifiable` — SwiftUI needs a stable `id` property.
    var id: String { fingerprint }
}

extension KeyInfo {
    /// Which of `keys`, all carrying `address`, to use for it: the pinned
    /// fingerprint when it is among them, else the first whose user ID for
    /// `address` is verified, else the first. Another key for the address
    /// listed before the pinned or verified one must not shadow it: the pin
    /// check would then report a changed key though the right one is here.
    static func preferring(_ pinned: String?, for address: String, in keys: [KeyInfo]) -> KeyInfo? {
        keys.first { $0.fingerprint == pinned } ?? keys.first { $0.isTrusted(for: address) } ?? keys.first
    }

    /// One key per address on `keys`, each chosen by `preferring(_:for:in:)`
    /// with that address's pin. A key carrying three user IDs is listed under all three.
    static func keysByAddress(_ keys: [KeyInfo], pinned: (String) -> String?) -> [String: KeyInfo] {
        Dictionary(grouping: keys.flatMap { key in key.emails.map { ($0, key) } }, by: \.0)
            .compactMapValues { pairs in
                preferring(pinned(pairs[0].0), for: pairs[0].0, in: pairs.map(\.1))
            }
    }
}

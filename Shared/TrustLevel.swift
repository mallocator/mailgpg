// TrustLevel.swift
// Shared — add to both MailGPG and MailGPGExtension targets

import Foundation

/// A GPG trust/validity level.
///
/// Used for two distinct purposes:
/// - **Owner trust** (field 8 in `gpg --with-colons`): how much you trust a key
///   *owner* to certify other keys in the web of trust. Stored in `KeyInfo.trustLevel`.
/// - **Calculated validity** (field 1): whether GPG considers a key valid, based on
///   local signatures (`lsign`) and web-of-trust calculations. Stored in `KeyInfo.validity`.
///
/// The raw values are what XPC carries. gpg's `n` reads as `.none`, and its `-`
/// as `.none` for validity but `.unknown` for owner trust, where it means not set.
///
/// Ordered weakest to strongest.
enum TrustLevel: String, Codable, CaseIterable, Comparable {
    case unknown  = "?"
    case none     = "-"
    case marginal = "m"
    case full     = "f"
    case ultimate = "u"

    /// Label used in the owner-trust picker.
    var displayName: String {
        switch self {
        case .unknown:  return "Not Set"
        case .none:     return "Do Not Trust"
        case .marginal: return "Marginal"
        case .full:     return "Full"
        case .ultimate: return "Ultimate (my key)"
        }
    }

    private var strength: Int {
        switch self {
        case .unknown:  return 0
        case .none:     return 1
        case .marginal: return 2
        case .full:     return 3
        case .ultimate: return 4
        }
    }

    static func < (lhs: TrustLevel, rhs: TrustLevel) -> Bool { lhs.strength < rhs.strength }

    /// Value used in GPG `--import-ownertrust` colon format (2–6).
    var gpgOwntrustValue: Int {
        switch self {
        case .unknown:  return 2
        case .none:     return 3
        case .marginal: return 4
        case .full:     return 5
        case .ultimate: return 6
        }
    }
}

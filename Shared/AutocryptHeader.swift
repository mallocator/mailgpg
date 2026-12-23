// AutocryptHeader.swift
// Shared — add to both MailGPG and MailGPGExtension targets

import Foundation

/// Parsing and building of the `Autocrypt:` mail header (Autocrypt Level 1).
///
/// Lives in `Shared` rather than beside its callers so it can be tested: the
/// extension's own sources are not compiled into `MailGPGTests`, and this reads
/// attacker-supplied text and writes into outgoing mail's headers — exactly the
/// code that should have tests.
public enum AutocryptHeader {

    public struct Parsed: Equatable {
        /// The address the header claims the key belongs to, lowercased.
        public let addr: String
        /// The transferable public key, decoded from base64.
        public let keyData: Data
    }

    /// Pull `addr` and `keydata` out of an `Autocrypt` header value.
    ///
    /// Attributes are semicolon-separated `name=value` pairs. Per the spec an
    /// attribute whose name begins with an underscore may be ignored, while an
    /// unrecognised attribute without that prefix means the whole header must
    /// be discarded — a receiver that ignored it could otherwise act on a
    /// header whose meaning was modified by a part it did not understand.
    ///
    /// Returns nil for anything malformed. It does not compare `addr` with the
    /// message's From address: for received mail use `usable(in:from:)`.
    public static func parse(_ value: String) -> Parsed? {
        var addr: String?
        var keydata: String?
        var hasUnknownCriticalAttribute = false

        for rawAttribute in value.components(separatedBy: ";") {
            let attribute = rawAttribute.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !attribute.isEmpty else { continue }
            guard let separator = attribute.firstIndex(of: "=") else {
                // A bare token is not a valid attribute.
                hasUnknownCriticalAttribute = true
                continue
            }
            let name = attribute[attribute.startIndex..<separator]
                .trimmingCharacters(in: .whitespaces)
                .lowercased()
            let rawValue = attribute[attribute.index(after: separator)...]
                .trimmingCharacters(in: .whitespaces)

            switch name {
            case "addr":           addr = rawValue.lowercased()
            case "keydata":        keydata = rawValue
            case "prefer-encrypt": break
            default:
                if !name.hasPrefix("_") { hasUnknownCriticalAttribute = true }
            }
        }

        guard !hasUnknownCriticalAttribute else { return nil }
        guard let addr, !addr.isEmpty, let keydata else { return nil }

        // Long headers are folded, which puts CRLF and spaces through the
        // middle of the base64. Strip whitespace before decoding.
        let compact = keydata.filter { !$0.isWhitespace }
        guard !compact.isEmpty,
              let data = Data(base64Encoded: compact, options: .ignoreUnknownCharacters),
              !data.isEmpty else { return nil }

        return Parsed(addr: addr, keyData: data)
    }

    /// The one header of a received mail whose key may be imported, given all of
    /// its `Autocrypt` values and its bare, lowercased From address.
    ///
    /// A header whose `addr` is not the From address is invalid: otherwise any
    /// sender could publish a key for any address. Invalid headers are skipped,
    /// but with several valid ones the spec discards them all.
    static func usable(in values: [String], from sender: String) -> Parsed? {
        let valid = values.compactMap(parse).filter { $0.addr == sender }
        return valid.count == 1 ? valid[0] : nil
    }

    /// The secret key whose public half goes into our outgoing `Autocrypt`
    /// header: the one that signs the mail, so recipients pin the key they
    /// will see signatures from.
    static func key(for sender: String, in keys: [KeyInfo], preferred: String?) -> KeyInfo? {
        OutgoingMessage.signingKey(for: sender, in: keys, preferred: preferred)
    }

    // MARK: - Outgoing header

    /// The value of our outgoing `Autocrypt` header, folded. Nil if it could
    /// break out of its own header field.
    static func value(for sender: String, keyData: Data) -> String? {
        // prefer-encrypt=nopreference, not mutual: MailKit gives an extension
        // no way to turn encryption on by itself, so claiming we encrypt by
        // default would be a promise we cannot keep.
        //
        // The keydata must be folded. RFC 5322 caps a header line at 998
        // octets, and base64 of a minimal key runs to 800 for ed25519 and about
        // 1250 for RSA-3072 — so an unfolded header is over the hard limit for
        // most real keys, not merely over the 78-octet recommendation.
        let value = "addr=\(sender); prefer-encrypt=nopreference;\r\n"
                  + " keydata=" + foldedBase64(keyData)

        // The difference between folding and header injection is one rule:
        // every CRLF must be followed by whitespace. Check it rather than trust
        // it — a value that could break out of its own field would let anything
        // in an address or key corrupt the message.
        return foldsSafely(value) ? value : nil
    }

    /// Base64 broken into continuation lines: CRLF followed by a space, which
    /// is how RFC 5322 folds a long header value. Receivers strip the folding
    /// before decoding — our own parser drops whitespace for the same reason.
    private static func foldedBase64(_ data: Data, width: Int = 72) -> String {
        let encoded = Array(data.base64EncodedString())
        return stride(from: 0, to: encoded.count, by: width)
            .map { String(encoded[$0..<min($0 + width, encoded.count)]) }
            .joined(separator: "\r\n ")
    }

    /// True when the value can only fold its own header field and can never
    /// terminate it — the property that separates folding from injection.
    ///
    /// Two rules, and the second is the one that is easy to miss: a line break
    /// must be CRLF (a bare CR is not a fold, and parsers disagree about
    /// whether it ends a line, which is exactly the ambiguity an attacker
    /// wants), and it must be followed by a space or tab.
    static func foldsSafely(_ value: String) -> Bool {
        let scalars = Array(value.unicodeScalars)
        var index = 0
        while index < scalars.count {
            let scalar = scalars[index]
            guard scalar == "\r" || scalar == "\n" else {
                index += 1
                continue
            }
            // A CR must be part of a CRLF pair; a lone LF is tolerated.
            var next = index + 1
            if scalar == "\r" {
                guard next < scalars.count, scalars[next] == "\n" else { return false }
                next += 1
            }
            guard next < scalars.count,
                  scalars[next] == " " || scalars[next] == "\t" else { return false }
            index = next + 1
        }
        return true
    }
}

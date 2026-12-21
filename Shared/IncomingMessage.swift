// IncomingMessage.swift
// Shared — add to both MailGPG and MailGPGExtension targets

import Foundation
import os

private let incomingLog = Logger(subsystem: "net.pyxzl.mailgpg", category: "encode")

/// The header parsing and sender check `decodedMessage` runs on a received
/// message.
///
/// Lives in `Shared` so it can be tested; the extension's own sources are not
/// compiled into the test target.
nonisolated enum IncomingMessage {

    /// Bare email address, stripped of any RFC 2822 display name and angle
    /// brackets, lowercased.
    /// e.g. "Marcel Haupt <marcel.haupt@proton.me>" → "marcel.haupt@proton.me"
    static func bareAddress(_ value: String) -> String {
        if let lt = value.firstIndex(of: "<"), let gt = value.lastIndex(of: ">"), lt < gt {
            return String(value[value.index(after: lt)..<gt])
                .trimmingCharacters(in: .whitespaces).lowercased()
        }
        return value.trimmingCharacters(in: .whitespaces).lowercased()
    }

    /// Bare address out of a raw `From:` header value: the `bareAddress` of
    /// everything before the first comma, so a list yields its first address.
    /// "Ravi <ravi@example.com>" and "ravi@example.com" both yield the address.
    ///
    /// The comma split is naive: a quoted display name with a comma in it
    /// ("Doe, Jane" <jane@example.com>) is cut at that comma (MGP-67).
    static func fromAddress(inHeaderValue value: String) -> String {
        bareAddress(value.components(separatedBy: ",").first ?? value)
    }

    /// Decode RFC 2047 encoded words (e.g. `=?UTF-8?Q?verschl=C3=BCsselter?=`) in a header value.
    static func decodeMIMEWords(_ value: String) -> String {
        let pattern = #"=\?([^?]+)\?([BbQq])\?([^?]*)\?="#
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return value }
        var result = value
        for match in regex.matches(in: value, range: NSRange(value.startIndex..., in: value)).reversed() {
            guard let fullRange    = Range(match.range,        in: value),
                  let charsetRange = Range(match.range(at: 1), in: value),
                  let encRange     = Range(match.range(at: 2), in: value),
                  let textRange    = Range(match.range(at: 3), in: value) else { continue }
            let charset  = String(value[charsetRange])
            let encoding = String(value[encRange]).uppercased()
            let text     = String(value[textRange])
            let strEnc   = String.Encoding(rawValue:
                CFStringConvertEncodingToNSStringEncoding(
                    CFStringConvertIANACharSetNameToEncoding(charset as CFString)))
            var data: Data?
            if encoding == "B" {
                data = Data(base64Encoded: text, options: .ignoreUnknownCharacters)
            } else { // Q-encoding: walk bytes, _ is space, =XX is hex byte
                var bytes = [UInt8](); var i = text.startIndex
                while i < text.endIndex {
                    if text[i] == "=", let j = text.index(i, offsetBy: 3, limitedBy: text.endIndex),
                       let byte = UInt8(String(text[text.index(after: i)..<j]), radix: 16) {
                        bytes.append(byte); i = j
                    } else {
                        bytes.append(text[i] == "_" ? 0x20 : text[i].asciiValue ?? 0x3F)
                        i = text.index(after: i)
                    }
                }
                data = Data(bytes)
            }
            if let data, let decoded = String(data: data, encoding: strEnc),
               let wordRange = result.range(of: String(value[fullRange])) {
                result.replaceSubrange(wordRange, with: decoded)
            }
        }
        return result
    }

    /// A valid signature proves someone held a private key. It does not prove
    /// that someone is the sender. Mail renders any verified signature as a
    /// signed badge, so without this check a message claiming to come from your
    /// bank, signed by a key its author generated ten minutes ago, reads as
    /// authenticated — the signer's address is shown, but as small print beside
    /// a reassuring badge.
    ///
    /// When the address the message claims to come from is none of the signing
    /// key's live user IDs — primary or not — the signature is reported as
    /// invalid with both addresses named.
    /// Encryption status is unaffected: `makeDecodedMessage` still marks the
    /// message encrypted via `wasEncrypted`, so only the signature badge drops.
    static func checkSignerMatchesSender(_ status: SecurityStatus, messageData: Data) -> SecurityStatus {
        let signers: [Signer]
        switch status {
        case .signed(let s), .encrypted(let s): signers = s
        default: return status
        }
        guard !signers.isEmpty else { return status }

        // A signature without a sender to check it against authenticates
        // nothing Mail shows: no From, two From headers, or one that yields
        // no address all report invalid rather than passing unchecked.
        let fromHeaders = RawMessage.headerValues("from", in: messageData)
        let from = fromHeaders.count == 1 ? fromAddress(inHeaderValue: decodeMIMEWords(fromHeaders[0])) : ""
        guard !from.isEmpty else {
            incomingLog.error("signed message without a single usable From address — signature will be reported as invalid")
            return .signatureInvalid(
                reason: "This message has no single sender address, so the signature does not authenticate it.")
        }

        // Trust is the validity of the user ID carrying From, not the key's:
        // a key verified for one address can carry anyone's address unverified.
        if signers.contains(where: { $0.hasAddress(from) }) {
            let vouching = signers.map { $0.vouching(for: from) }
            if case .encrypted = status { return .encrypted(signers: vouching) }
            return .signed(signers: vouching)
        }

        let named = signers.map(\.email).filter { !$0.isEmpty }
        let signerList = named.isEmpty ? "an unidentified key" : named.joined(separator: ", ")
        incomingLog.error("signer/sender mismatch — signature will be reported as invalid")
        return .signatureInvalid(
            reason: "Signed by \(signerList), but this message claims to be from \(from). "
                  + "The signature does not authenticate the sender.")
    }
}

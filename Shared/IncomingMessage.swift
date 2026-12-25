// IncomingMessage.swift
// Shared — add to both MailGPG and MailGPGExtension targets

import Foundation
import os

private let incomingLog = Logger(subsystem: "net.pyxzl.mailgpg", category: "encode")

/// The header parsing and sender check `decodedMessage` runs on a received
/// message.
///
/// Lives in `Shared` so it can be tested; the extension's own sources are not
/// compiled into `MailGPGTests`.
nonisolated enum IncomingMessage {

    /// Bare email address, stripped of any RFC 2822 display name and angle
    /// brackets, lowercased.
    /// e.g. "Marcel Haupt <marcel.haupt@proton.me>" → "marcel.haupt@proton.me"
    ///
    /// `value` is one address, so a comma belongs to its name even unquoted. A
    /// quote or parenthesis that never closes does too: `5" disk <a@example.com>`.
    static func bareAddress(_ value: String) -> String {
        var value = value
        var parsed = mailboxes(in: value, isList: false)
        while let unclosed = parsed.unclosed {
            value.removeAll { $0 == unclosed }
            parsed = mailboxes(in: value, isList: false)
        }
        return parsed.addresses.first ?? ""
    }

    /// Bare address out of a raw `From:` header value, or "" unless it holds
    /// exactly one mailbox. "Ravi <ravi@example.com>", "ravi@example.com" and
    /// "\"Doe, Ravi\" <ravi@example.com>" all yield the address; a list of two
    /// mailboxes yields "".
    ///
    /// Pass the raw value, not one run through `decodeMIMEWords`: an encoded
    /// word can decode to a comma.
    static func fromAddress(inHeaderValue value: String) -> String {
        let addresses = mailboxes(in: value, isList: true).addresses
        return addresses.count == 1 ? addresses[0] : ""
    }

    /// The lowercased address of each mailbox in `value`, and the quote or
    /// parenthesis that opens in it without closing. Commas separate mailboxes
    /// only in a list.
    ///
    /// Commas and angle brackets inside quoted strings and comments are not
    /// syntax (RFC 5322 3.2.4, 3.2.2). Quoted text stays, as it can be part of
    /// the address: `"a b"@example.com`.
    private static func mailboxes(in value: String, isList: Bool) -> (addresses: [String], unclosed: Character?) {
        var addresses = [String](), current = "", angleAddr: String?
        var inQuote = false, escaped = false, commentDepth = 0, inAngle = false
        func append(_ char: Character) {
            if inAngle { angleAddr?.append(char) } else { current.append(char) }
        }
        func endMailbox() {
            let address = (angleAddr ?? current).trimmingCharacters(in: .whitespaces).lowercased()
            if !address.isEmpty { addresses.append(address) }
            current = ""; angleAddr = nil
        }
        for char in value {
            if inQuote { append(char) }
            if escaped { escaped = false; continue }
            if inQuote || commentDepth > 0, char == "\\" { escaped = true; continue }
            if inQuote { if char == "\"" { inQuote = false }; continue }
            if commentDepth > 0 {
                if char == "(" { commentDepth += 1 } else if char == ")" { commentDepth -= 1 }
                continue
            }
            switch char {
            case "\"": inQuote = true; append(char)
            case "(": commentDepth = 1
            case "<": inAngle = true; angleAddr = ""
            case ">": inAngle = false
            case "," where isList && !inAngle: endMailbox()
            default: append(char)
            }
        }
        endMailbox()
        return (addresses, inQuote ? "\"" : commentDepth > 0 ? "(" : nil)
    }

    /// Decode RFC 2047 encoded words (e.g. `=?UTF-8?Q?verschl=C3=BCsselter?=`) in a header value.
    /// White space between two of them only separates them (RFC 2047 6.2).
    static func decodeMIMEWords(_ value: String) -> String {
        let pattern = #"=\?([^?]+)\?([BbQq])\?([^?]*)\?="#
        let value = value.replacingOccurrences(of: "(\(pattern))\\s+(?=\(pattern))", with: "$1",
                                               options: .regularExpression)
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return value }
        var result = ""
        var end = value.startIndex // of what is in `result` or `run`
        var run = [Data](), runCharset = "" // adjacent words in one charset
        func endRun() {
            result += decode(words: run, charset: runCharset)
            run = []
        }
        for match in regex.matches(in: value, range: NSRange(value.startIndex..., in: value)) {
            guard let fullRange    = Range(match.range,        in: value),
                  let charsetRange = Range(match.range(at: 1), in: value),
                  let encRange     = Range(match.range(at: 2), in: value),
                  let textRange    = Range(match.range(at: 3), in: value),
                  let data = encodedWordBytes(value[textRange], encoding: value[encRange]) else { continue }
            // "utf-8*en" names a language too (RFC 2231 5).
            let charset = value[charsetRange].prefix { $0 != "*" }.lowercased()
            if fullRange.lowerBound != end || charset != runCharset { endRun() }
            result += value[end..<fullRange.lowerBound]
            run.append(data)
            runCharset = charset
            end = fullRange.upperBound
        }
        endRun()
        return result + value[end...]
    }

    /// The bytes of an encoded word's text; nil when its base64 is broken.
    private static func encodedWordBytes(_ text: Substring, encoding: Substring) -> Data? {
        if encoding.uppercased() == "B" {
            return Data(base64Encoded: String(text), options: .ignoreUnknownCharacters)
        }
        // Q-encoding: walk bytes, _ is space, =XX is hex byte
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
        return Data(bytes)
    }

    /// Adjacent encoded words in one charset. Each is a text by itself (RFC
    /// 2047 5), but some senders split a character across two: when one does
    /// not fit its charset alone, their joined bytes may.
    private static func decode(words: [Data], charset: String) -> String {
        let texts = words.map { strictlyDecode($0, charset: charset) }
        if texts.contains(nil), let text = strictlyDecode(Data(words.joined()), charset: charset) { return text }
        return zip(texts, words).map { $0 ?? decode($1, charset: charset) }.joined()
    }

    /// Text in the charset its sender named; nil when that is unknown or does
    /// not fit.
    static func strictlyDecode(_ data: Data, charset: String) -> String? {
        // "utf-8*en" names a language too (RFC 2231 5).
        let name = charset.prefix { $0 != "*" }
        let encoding = CFStringConvertIANACharSetNameToEncoding(String(name) as CFString)
        guard encoding != kCFStringEncodingInvalidId else { return nil }
        return String(data: data, encoding: String.Encoding(
            rawValue: CFStringConvertEncodingToNSStringEncoding(encoding)))
    }

    /// Header text in the charset its sender named. A charset that is unknown
    /// or does not fit reads as UTF-8 with replacement characters.
    static func decode(_ data: Data, charset: String) -> String {
        if let text = strictlyDecode(data, charset: charset) { return text }
        // The strict decode failed: most of the text is better than none.
        // swiftlint:disable:next optional_data_string_conversion
        return String(decoding: data, as: UTF8.self)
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
        // no address or two all report invalid rather than passing unchecked.
        let fromHeaders = RawMessage.headerValues("from", in: messageData)
        let from = fromHeaders.count == 1 ? fromAddress(inHeaderValue: fromHeaders[0]) : ""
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

    /// Why decryption or checking a signature failed, for the reader. The helper
    /// words what gpg reported (`GPGServiceImpl.decryptionFailure` and
    /// `verificationFailure`); an error from XPC itself
    /// means the helper could not be asked.
    static func failureReason(_ error: any Error) -> String {
        let error = error as NSError
        let isXPC = error.domain == NSCocoaErrorDomain
            && (NSXPCConnectionErrorMinimum...NSXPCConnectionErrorMaximum).contains(error.code)
        return isXPC ? GPGXPCError.hostAppNotRunningMessage : error.localizedDescription
    }

    /// The reason while gpg still runs after the wait in `DecodeCache`.
    static let decryptionPendingReason = "GnuPG has not finished yet; it may be waiting for your passphrase. "
        + "Open the message again afterwards."

    /// What Mail is given to display for an encrypted `message` that could not
    /// be decrypted: `reason` as plain text under the message's own headers.
    /// Never the ciphertext: Mail's indexer looped on that and crashed.
    static func undecryptedMessage(_ message: Data, reason: String) -> Data {
        let text = "MailGPG could not decrypt this message.\n\n\(reason)\n"
        return RawMessage.replacingBody(of: message, with: Data(
            ("Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 8bit\n\n" + text).utf8))
    }

    /// What Mail is given to display for a multipart/signed `message` whose
    /// signature was checked: the signed entity under the message's headers
    /// when Mail is told of signers or encryption, else the message as it is.
    ///
    /// Mail counts an application/pgp-signature part as an attachment. It holds
    /// its database's only write connection while it waits for attachments to
    /// be made, and making one stores the flags of a message with signers or
    /// encryption, which needs that connection. Sending a signed message hung
    /// there and lost it (mahaupt/mailgpg#20).
    static func displayedMessage(_ message: Data, signedEntity: Data, status: SecurityStatus,
                                 wasEncrypted: Bool = false) -> Data {
        switch status {
        case .signed, .encrypted: break
        default: guard wasEncrypted else { return message }
        }
        return RawMessage.replacingBody(of: message, with: signedEntity)
    }
}

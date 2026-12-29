// RawMessage.swift
// Shared — add to both MailGPG and MailGPGExtension targets

import Foundation

/// Byte-level reading of a raw RFC 2822 message, before anything is decoded.
///
/// Lives in `Shared` so it can be tested — the extension's own sources are not
/// compiled into `MailGPGTests` — and so the host app and the extension find
/// the end of the header block the same way.
nonisolated enum RawMessage {

    /// Headers grow past 4 KB (DKIM, ARC, Received, …) but never anywhere near
    /// this. Without a bound, a pure-CRLF message, which contains no "\n\n" at
    /// all, had its whole body scanned for one, on every call for every message.
    static let headerSearchLimit = 256 * 1024

    /// How many levels of nested parts are read, the message itself being the
    /// first. Real mail has a handful. Every reader calls itself once per level,
    /// so without a limit a crafted message overflows the stack.
    static let nestingLimit = 20

    /// The blank line that ends the header block: whichever of CRLF CRLF and
    /// LF LF comes first within `headerSearchLimit`.
    ///
    /// Trying "\r\n\r\n" before "\n\n" is wrong: if the headers use LF but the
    /// body contains CRLF content (quoted text from a decrypted Mailvelope
    /// message, an attached message), the split lands on a CRLF blank line
    /// *inside the body*, and the body is read as headers.
    static func endOfHeaders(in data: Data) -> Range<Data.Index>? {
        // Data slices share their parent's indices, so ranges found in the
        // window are valid indices into `data`.
        let window = data.prefix(headerSearchLimit)
        let crlf = window.range(of: Data("\r\n\r\n".utf8))
        let lf   = window.range(of: Data("\n\n".utf8))
        switch (crlf, lf) {
        case let (crlf?, lf?): return crlf.lowerBound < lf.lowerBound ? crlf : lf
        case let (crlf?, nil): return crlf
        case let (nil, lf):    return lf
        }
    }

    /// The header block, or the first 4 KB when no blank line ends it.
    static func headerBlock(in data: Data) -> Data {
        endOfHeaders(in: data).map { data[..<$0.lowerBound] } ?? data.prefix(4096)
    }

    /// What `decodedMessage` has to do with a message: decrypt, verify, or
    /// nothing.
    struct PGPContent: Equatable {
        let isEncrypted: Bool
        let isSigned: Bool
    }

    private static let armorBegin = "-----BEGIN PGP MESSAGE-----"
    private static let armorEnd = "-----END PGP MESSAGE-----"
    private static let inlineMessageMarker = Data(armorBegin.utf8)
    /// `inlineMessageMarker` in base64. Its 27 bytes encode to exactly these 36
    /// characters when the armour starts the part, and they fit on its first line.
    private static let base64MessageMarker = Data("LS0tLS1CRUdJTiBQR1AgTUVTU0FHRS0tLS0t".utf8)
    /// Pieces of `inlineMessageMarker` as they stand in a part, unencoded and at
    /// each of the three places base64 can start them. A line break of the
    /// transfer encoding can split one piece, not both.
    private static let markerPieces: [Data] = ["BEGIN PGP", "MESSAGE-----"].flatMap { piece in
        [Data(piece.utf8)] + (0..<3).map { offset in
            // Only the characters that the neighbouring bytes don't change.
            let encoded = (Data(count: offset) + Data(piece.utf8)).base64EncodedData()
            return Data(encoded[((offset * 8 + 5) / 6)..<((offset + piece.utf8.count) * 8 / 6)])
        }
    }
    /// The type of the version part of PGP/MIME, whose encrypted part can be
    /// base64 of binary OpenPGP data and hold neither marker.
    private static let versionPartType = "application/pgp-encrypted"
    private static let inlineSignedMarker = Data("-----BEGIN PGP SIGNED MESSAGE-----".utf8)

    /// Classify a message from its own Content-Type first, and scan the body
    /// for inline armour only when that does not decide.
    ///
    /// Only the top-level Content-Type counts. It is found anywhere in the
    /// header block rather than a fixed prefix: routing headers added by
    /// Gmail, Exchange, etc. (DKIM, ARC, Received, ...) can push it well past
    /// 4 KB. `multipart/signed` or a `boundary=` in any other header is text
    /// the sender chose, and reading it as the message's structure let a
    /// genuine signature vouch for text Mail displays from other parts. When
    /// the Content-Type says RFC 3156, the body is not looked at: a
    /// multipart/signed message quoting an armoured encrypted block was
    /// otherwise taken down the decrypt path, labelled encrypted, and its real
    /// signature never verified. The body scans are byte searches, so ordinary
    /// large messages never become a Swift String.
    static func pgpContent(of data: Data) -> PGPContent {
        if isMIMEEncrypted(data) {
            return PGPContent(isEncrypted: true, isSigned: false)
        }
        if let contentType = contentType(of: data) {
            if mediaType(of: contentType) == "multipart/signed",
               parameter("protocol", in: contentType)?.lowercased() == "application/pgp-signature" {
                return PGPContent(isEncrypted: false, isSigned: true)
            }
        }
        // Inline PGP (e.g. Mailvelope): the armour is in the body.
        let isEncrypted = inlineArmorSource(in: data) != nil
        return PGPContent(isEncrypted: isEncrypted, isSigned: data.range(of: inlineSignedMarker) != nil)
    }

    /// Where to look for the inline block a message is encrypted with: its own
    /// part holding one, or the whole message when there is nothing else to
    /// read. Nil when it has no block, or only in attachments and forwarded
    /// messages: decrypting one of those would replace the sender's own text.
    static func inlineArmorSource(in message: Data) -> Data? {
        // The parts are only taken apart once a marker is in there.
        let hasMarker = message.range(of: inlineMessageMarker) != nil
        guard hasMarker || message.range(of: Data(versionPartType.utf8)) != nil
                || markerPieces.contains(where: { message.range(of: $0) != nil }) else { return nil }
        let parts = ownParts(of: message)
        let armored = parts.filter { $0.isArmored }
        if let part = armored.first(where: { $0.mediaType == "text/plain" }) ?? armored.first { return part.entity }
        // HTML that only decoding shows to be a block, unless the plain text
        // holds the block too, among other text.
        if !parts.contains(where: { $0.mediaType == "text/plain"
                && decodedBody(of: $0.entity).range(of: inlineMessageMarker) != nil }),
           let html = parts.first(where: { $0.mediaType == "text/html" && loneArmor(in: $0.entity) != nil }) {
            return html.entity
        }
        guard parts.allSatisfy({ $0.isBlank }) else { return nil }
        return hasMarker || hasBase64ArmorText(message) ? message : nil
    }

    /// A part Mail shows as the message itself, see `ownParts`.
    private struct OwnPart {
        let entity: Data
        let mediaType: String
        /// Whether the message is encrypted with a block in this part.
        let isArmored: Bool
        /// Whether decrypting another part would hide nothing readable here.
        let isBlank: Bool
    }

    /// The parts within `nestingLimit` that are the message's own content: text
    /// that is not an attachment, PGP/MIME inside another multipart (a mailing
    /// list adds its footer that way), and forwarded messages, never armoured.
    private static func ownParts(of entity: Data, depth: Int = 0) -> [OwnPart] {
        guard depth < nestingLimit else { return [] }
        let contentType = contentType(of: entity) ?? "text/plain"
        let mediaType = mediaType(of: contentType)
        if mediaType.hasPrefix("multipart/") {
            guard let boundary = parameter("boundary", in: contentType), !boundary.isEmpty,
                  let headersEnd = endOfHeaders(in: entity) else { return [] }
            let parts = bodyParts(of: entity[headersEnd.upperBound...], boundary: boundary)
            if parts.contains(where: isVersionPart),
               entity.range(of: inlineMessageMarker) != nil || ciphertextPart(in: parts) != nil {
                return [OwnPart(entity: entity, mediaType: mediaType, isArmored: true, isBlank: false)]
            }
            return parts.flatMap { ownParts(of: $0, depth: depth + 1) }
        }
        if mediaType == "message/rfc822" {
            return [OwnPart(entity: entity, mediaType: mediaType, isArmored: false, isBlank: false)]
        }
        guard mediaType.hasPrefix("text/"), !isAttachment(entity, contentType: contentType) else { return [] }
        let isArmored = entity.range(of: inlineMessageMarker) != nil || hasBase64ArmorText(entity)
        return [OwnPart(entity: entity, mediaType: mediaType, isArmored: isArmored, isBlank: isBlankText(entity))]
    }

    /// Whether a part is the version part of PGP/MIME, which tells it from other
    /// mail: Exchange turns multipart/encrypted into multipart/mixed. Some
    /// clients label an encrypted file with that type.
    static func isVersionPart(_ part: Data) -> Bool {
        mediaType(of: contentType(of: part) ?? "") == versionPartType && !holdsCiphertext(part)
    }

    /// The encrypted part of PGP/MIME, headers included: the first one after the
    /// version part that holds an OpenPGP message, else the last one before it,
    /// as some senders swap the two. Nil without a version part.
    static func ciphertextPart(in parts: [Data]) -> Data? {
        guard let version = parts.firstIndex(where: isVersionPart) else { return nil }
        return parts[(version + 1)...].first(where: holdsCiphertext) ?? parts[..<version].last(where: holdsCiphertext)
    }

    /// Whether a part's body, decoded when it is base64, is an OpenPGP message:
    /// armoured, or binary starting with a session key packet (RFC 9580 §5.1, §5.3).
    static func holdsCiphertext(_ part: Data) -> Bool {
        if part.range(of: inlineMessageMarker) != nil { return true }
        guard let headersEnd = endOfHeaders(in: part) else { return false }
        var body = Data(part[headersEnd.upperBound...])
        if headerValues("content-transfer-encoding", in: part).first?.lowercased() == "base64" {
            body = Data(base64Encoded: body, options: .ignoreUnknownCharacters) ?? Data()
        }
        guard let first = body.first else { return false }
        // Bit 6 tells the two header formats apart (RFC 9580 §4.2).
        let packetType = first & 0x40 != 0 ? first & 0x3F : (first & 0x3C) >> 2
        return first & 0x80 != 0 && [1, 3].contains(packetType) || body.range(of: inlineMessageMarker) != nil
    }

    /// Whether a text part is a file: marked as an attachment, or named.
    private static func isAttachment(_ entity: Data, contentType: String) -> Bool {
        let disposition = headerValues("content-disposition", in: entity).first?.lowercased() ?? ""
        return mediaType(of: disposition) == "attachment" || disposition.contains("filename")
            || parameter("name", in: contentType) != nil
    }

    /// Whether a text part shows nothing, as clients add beside an attachment
    /// sent without a word.
    private static func isBlankText(_ entity: Data) -> Bool {
        shownText(of: entity).allSatisfy(\.isWhitespace)
    }

    /// The text a text part shows, its transfer encoding and HTML undone.
    private static func shownText(of entity: Data) -> String {
        // Lenient: text in another charset is text too, and a stray byte in
        // damaged armour is no reason to say less.
        // swiftlint:disable:next optional_data_string_conversion
        let body = String(decoding: decodedBody(of: entity), as: UTF8.self)
        let isHTML = mediaType(of: contentType(of: entity) ?? "") == "text/html"
        return isHTML ? HTMLText.text(of: body) : body
    }

    /// Whether a text/plain part within `nestingLimit` is base64-encoded armour,
    /// as gpg4o and Exchange gateways send it. An encrypted attachment alone
    /// does not count: the host app has no text to decrypt then, and readable
    /// mail would show an error.
    private static func hasBase64ArmorText(_ entity: Data, depth: Int = 0) -> Bool {
        guard depth < nestingLimit, let headersEnd = endOfHeaders(in: entity) else { return false }
        let contentType = contentType(of: entity) ?? "text/plain"
        let body = entity[headersEnd.upperBound...]
        if mediaType(of: contentType).hasPrefix("multipart/") {
            guard let boundary = parameter("boundary", in: contentType), !boundary.isEmpty else { return false }
            return bodyParts(of: body, boundary: boundary).contains { hasBase64ArmorText($0, depth: depth + 1) }
        }
        return mediaType(of: contentType) == "text/plain"
            && headerValues("content-transfer-encoding", in: entity).first?.lowercased() == "base64"
            && body.range(of: base64MessageMarker) != nil
    }

    /// Whether the message's own Content-Type is RFC 3156 multipart/encrypted.
    /// Unlike `pgpContent`, the body is not scanned for inline armour: a signed
    /// text part quoting an armoured block is text, not ciphertext to open.
    static func isMIMEEncrypted(_ data: Data) -> Bool {
        guard let contentType = contentType(of: data) else { return false }
        return mediaType(of: contentType) == "multipart/encrypted"
            && parameter("protocol", in: contentType)?.lowercased() == "application/pgp-encrypted"
    }

    /// Whether nothing in the message can be read without decrypting it: it is
    /// multipart/encrypted, alone or as the signed part of multipart/signed, or
    /// holds one encrypted part, as PGP/MIME or as text that is only the
    /// armoured block, and otherwise only blank text. Mail that quotes a block,
    /// or has anything else in it, is not.
    static func holdsOnlyCiphertext(_ data: Data) -> Bool {
        isMIMEEncrypted(data) || signedParts(of: data).map { isMIMEEncrypted($0.signed) } == true
            || isOnlyCiphertext(data)
    }

    private static func isOnlyCiphertext(_ entity: Data, depth: Int = 0) -> Bool {
        guard depth < nestingLimit else { return false }
        guard var parts = parts(of: entity) else {
            // A block in a file of its own is an attachment, not the message.
            let isFile = depth > 0 && isAttachment(entity, contentType: contentType(of: entity) ?? "")
            return !isFile && loneArmor(in: entity) != nil
        }
        parts.removeAll { isBlank($0, depth: depth + 1) }
        // PGP/MIME, whatever the multipart's own type says.
        if parts.count == 2, let version = parts.firstIndex(where: isVersionPart) {
            let encrypted = parts[1 - version]
            let mediaType = mediaType(of: contentType(of: encrypted) ?? "text/plain")
            let isReadable = ["text/", "message/", "multipart/"].contains(where: mediaType.hasPrefix)
            return isReadable ? loneArmor(in: encrypted) != nil : holdsCiphertext(encrypted)
        }
        // The parts of multipart/alternative are one text in several forms.
        let isAlternative = mediaType(of: contentType(of: entity) ?? "") == "multipart/alternative"
        return (parts.count == 1 || isAlternative && !parts.isEmpty)
            && parts.allSatisfy { isOnlyCiphertext($0, depth: depth + 1) }
    }

    /// Whether an entity is blank text, or a multipart of nothing else.
    private static func isBlank(_ entity: Data, depth: Int) -> Bool {
        guard depth < nestingLimit else { return false }
        if let parts = parts(of: entity) {
            return !parts.isEmpty && parts.allSatisfy { isBlank($0, depth: depth + 1) }
        }
        let contentType = contentType(of: entity) ?? "text/plain"
        return mediaType(of: contentType).hasPrefix("text/") && !isAttachment(entity, contentType: contentType)
            && isBlankText(entity)
    }

    /// Whether an encrypted message also has readable text outside its encrypted
    /// blocks, which decrypting it leaves out: above or below a block, in a part
    /// of its own such as a mailing list's footer, or in a forwarded message.
    /// Text in a named file is an attachment and doesn't count.
    static func hasTextBesideCiphertext(_ entity: Data, depth: Int = 0) -> Bool {
        guard depth < nestingLimit else { return false }
        if let parts = parts(of: entity) {
            return parts.contains { hasTextBesideCiphertext($0, depth: depth + 1) }
        }
        let contentType = contentType(of: entity) ?? "text/plain"
        let mediaType = mediaType(of: contentType)
        if mediaType == "message/rfc822" { return true }
        guard mediaType.hasPrefix("text/"), !isAttachment(entity, contentType: contentType) else { return false }
        var rest = shownText(of: entity)[...]
        while let begin = rest.range(of: armorBegin),
              let end = rest.range(of: armorEnd, range: begin.upperBound..<rest.endIndex) {
            guard rest[..<begin.lowerBound].allSatisfy(\.isWhitespace) else { return true }
            rest = rest[end.upperBound...]
        }
        return !rest.allSatisfy(\.isWhitespace)
    }

    /// The parts of a multipart entity, nil for any other.
    private static func parts(of entity: Data) -> [Data]? {
        guard let contentType = contentType(of: entity), mediaType(of: contentType).hasPrefix("multipart/"),
              let boundary = parameter("boundary", in: contentType), !boundary.isEmpty,
              let headersEnd = endOfHeaders(in: entity) else { return nil }
        return bodyParts(of: entity[headersEnd.upperBound...], boundary: boundary)
    }

    /// The armoured block that is all the text of a text/plain or text/html
    /// entity, its transfer encoding and HTML undone. Nil with other text.
    static func loneArmor(in entity: Data) -> String? {
        let mediaType = mediaType(of: contentType(of: entity) ?? "text/plain")
        guard mediaType == "text/plain" || mediaType == "text/html" else { return nil }
        let text = shownText(of: entity).trimmingCharacters(in: .whitespacesAndNewlines)
        let begin = armorBegin, end = armorEnd
        guard text.hasPrefix(begin), text.hasSuffix(end), text.components(separatedBy: end).count == 2 else { return nil }
        guard mediaType == "text/html" else { return text }
        // HTML adds and drops blank lines, and the one after the armour headers
        // matters (RFC 9580 §6.2). Only headers hold a colon.
        let lines = text.dropFirst(begin.count).dropLast(end.count).split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        let headers = lines.prefix { $0.contains(":") }
        return ([begin] + headers + [""] + lines.dropFirst(headers.count) + [end]).joined(separator: "\n")
    }

    /// The body of a single part, its transfer encoding undone.
    private static func decodedBody(of entity: Data) -> Data {
        // A part without headers starts with the blank line; one without a
        // blank line has no body.
        if entity.first == UInt8(ascii: "\n") || entity.first == UInt8(ascii: "\r") { return entity }
        guard let headersEnd = endOfHeaders(in: entity) else { return Data() }
        return decodedTransferData(Data(entity[headersEnd.upperBound...]),
                                   encoding: headerValues("content-transfer-encoding", in: entity).first)
    }

    /// `message` with its body replaced by `entity`, a MIME entity (headers,
    /// blank line, body) such as the signed part of a multipart/signed message.
    /// The envelope keeps every header but its Content-* ones; the entity's
    /// Content-* headers say what the new body is. Its other headers have no
    /// meaning in a part (RFC 2045 §9) and are dropped: a From in the signed
    /// part would become a second sender that nothing checked. Written with
    /// `message`'s line endings: Mail passes its stored form, with LF, and
    /// shows a decoded message with CRLF as one without content.
    static func replacingBody(of message: Data, with entity: Data) -> Data {
        let entity = normalizedToCRLF(entity)
        // Not `endOfHeaders`: an entity may start with the blank line (no
        // headers), and headers past its limit must not get through either.
        let entityHeaders: Data, blankLineAndBody: Data
        if entity.starts(with: Data("\r\n".utf8)) {
            (entityHeaders, blankLineAndBody) = (Data(), entity)
        } else if let end = entity.range(of: Data("\r\n\r\n".utf8)) {
            (entityHeaders, blankLineAndBody) = (entity[..<end.lowerBound], entity[(end.lowerBound + 2)...])
        } else {
            (entityHeaders, blankLineAndBody) = (entity, Data("\r\n".utf8))
        }
        let isContentHeader = { (field: String) in field.lowercased().hasPrefix("content-") }
        let fields = headerFields(in: headerBlock(in: message)).filter { !isContentHeader($0) }
            + headerFields(in: entityHeaders).filter(isContentHeader)
        let result = Data(fields.map { $0 + "\r\n" }.joined().utf8) + blankLineAndBody
        return usesCRLF(message) ? result : normalizedToLF(result)
    }

    /// Whether the first line ends in CRLF. The first alone decides: a stray
    /// CRLF in the body says nothing about how the message is stored.
    static func usesCRLF(_ message: Data) -> Bool {
        guard let newline = message.firstIndex(of: UInt8(ascii: "\n")) else { return true }
        return message[..<newline].last == UInt8(ascii: "\r")
    }

    /// `data` with every CRLF turned into LF.
    private static func normalizedToLF(_ data: Data) -> Data {
        var out = Data(capacity: data.count)
        for byte in data {
            if byte == UInt8(ascii: "\n"), out.last == UInt8(ascii: "\r") { out.removeLast() }
            out.append(byte)
        }
        return out
    }

    /// The fields of a header block, each with its continuation lines.
    private static func headerFields(in headers: Data) -> [String] {
        // Lenient: headers are ASCII by specification, and a stray byte must
        // not hide a header.
        // swiftlint:disable:next optional_data_string_conversion
        let block = String(decoding: headers, as: UTF8.self)
        var fields: [String] = []
        for line in block.split(omittingEmptySubsequences: false, whereSeparator: { $0 == "\n" || $0 == "\r\n" }) {
            if line.first == " " || line.first == "\t", !fields.isEmpty {
                fields[fields.count - 1] += "\r\n" + line
            } else if !line.isEmpty {
                fields.append(String(line))
            }
        }
        return fields
    }

    /// `message` without header `name` and its continuation lines. Everything
    /// else, the body included, is the original bytes, so a message that is
    /// sent as it is otherwise stays exactly that.
    static func removingHeader(_ name: String, from message: Data) -> Data {
        guard let blank = endOfHeaders(in: message) else { return message }
        // The blank line's first half ends the last header line.
        let end = message.index(blank.lowerBound, offsetBy: blank.count / 2)
        let prefix = Data((name.lowercased() + ":").utf8)
        var out = Data()
        var skipping = false
        var lineStart = message.startIndex
        while lineStart < end {
            let newline = message[lineStart..<end].firstIndex(of: UInt8(ascii: "\n"))
            let lineEnd = newline.map { message.index(after: $0) } ?? end
            let line = message[lineStart..<lineEnd]
            let isContinuation = line.first == UInt8(ascii: " ") || line.first == UInt8(ascii: "\t")
            if !isContinuation {
                // ASCII lowercase; header names are letters, digits and "-".
                skipping = Data(line.prefix(prefix.count).map { $0 | 0x20 }) == prefix
            }
            if !skipping { out.append(line) }
            lineStart = lineEnd
        }
        out.append(message[end...])
        return out
    }

    // MARK: - Content-Type

    /// The message's own Content-Type value, unfolded; nil when there is none
    /// or more than one. Which of two Content-Type headers Mail would go by is
    /// not ours to guess.
    static func contentType(of data: Data) -> String? {
        let values = headerValues("content-type", in: data)
        return values.count == 1 ? values[0] : nil
    }

    /// Every value of header `name` in the header block, in order, with folded
    /// continuation lines joined (RFC 5322 §2.2.3). Reading only the first
    /// line made a folded `From:` look empty, which skipped the check that
    /// the signer carries the sender's address.
    static func headerValues(_ name: String, in data: Data) -> [String] {
        // Lenient: headers are ASCII by specification, and a stray byte must
        // not hide a header.
        // swiftlint:disable:next optional_data_string_conversion
        let block = String(decoding: headerBlock(in: data), as: UTF8.self)
        let prefix = name.lowercased() + ":"
        var values: [String] = []
        var current: String?
        // "\r\n" is a single Character, so it is a separator of its own.
        for line in block.split(omittingEmptySubsequences: false, whereSeparator: { $0 == "\n" || $0 == "\r\n" }) {
            if line.first == " " || line.first == "\t" {
                if let value = current {
                    let continuation = line.trimmingCharacters(in: .whitespaces)
                    current = value.isEmpty ? continuation : value + " " + continuation
                }
                continue
            }
            if let value = current { values.append(value) }
            current = nil
            if line.lowercased().hasPrefix(prefix) {
                current = line.dropFirst(prefix.count).trimmingCharacters(in: .whitespaces)
            }
        }
        if let value = current { values.append(value) }
        return values
    }

    /// `type/subtype` of a Content-Type value, lowercased.
    static func mediaType(of contentType: String) -> String {
        (contentType.split(separator: ";").first ?? "")
            .trimmingCharacters(in: .whitespaces).lowercased()
    }

    /// A parameter of a Content-Type value, quoted or not. Boundaries and
    /// protocol names cannot contain ";" (RFC 2046 §5.1.1).
    static func parameter(_ name: String, in contentType: String) -> String? {
        for piece in contentType.split(separator: ";").dropFirst() {
            let pair = piece.split(separator: "=", maxSplits: 1)
            guard pair.count == 2,
                  pair[0].trimmingCharacters(in: .whitespaces).lowercased() == name else { continue }
            var value = pair[1].trimmingCharacters(in: .whitespaces)
            if value.count >= 2, value.hasPrefix("\""), value.hasSuffix("\"") {
                value = String(value.dropFirst().dropLast())
            }
            return value
        }
        return nil
    }

    // MARK: - Line endings

    /// `entity` with `normalize`, which changes line endings, applied to
    /// everything but its binary files, at every level of multipart and in
    /// forwarded messages up to `nestingLimit`: a line break there is data.
    static func normalizingLineEndings(in entity: Data, depth: Int = 0, with normalize: (Data) -> Data) -> Data {
        guard depth < nestingLimit, let headersEnd = endOfHeaders(in: entity) else { return normalize(entity) }
        let body = entity[headersEnd.upperBound...]
        if isBinaryFile(entity) { return normalize(entity[..<headersEnd.upperBound]) + body }
        let contentType = contentType(of: entity) ?? "text/plain"
        let mediaType = mediaType(of: contentType)
        var nested: [Range<Data.Index>] = []
        if mediaType == "message/rfc822" {
            nested = [body.startIndex..<body.endIndex]
        } else if mediaType.hasPrefix("multipart/"), let boundary = parameter("boundary", in: contentType), !boundary.isEmpty {
            nested = bodyPartRanges(of: body, boundary: boundary)
        }
        var out = Data()
        var copied = entity.startIndex
        for part in nested {
            var end = part.upperBound
            // With LF headers, a CR before the delimiter's LF is the file's last byte.
            if entity[end...].first == UInt8(ascii: "\r"), isBinaryFile(entity[part]),
               endOfHeaders(in: entity[part])?.count == 2 { end = entity.index(after: end) }
            out.append(normalize(entity[copied..<part.lowerBound]))
            out.append(normalizingLineEndings(in: entity[part.lowerBound..<end], depth: depth + 1, with: normalize))
            copied = end
        }
        return out + normalize(entity[copied...])
    }

    /// Whether a part is a file sent as it is, not text Mail shows. Multiparts
    /// and forwarded messages are labelled binary when a part in them is.
    private static func isBinaryFile(_ part: Data) -> Bool {
        // A part that starts with the blank line has no headers.
        guard part.first != UInt8(ascii: "\n"), part.first != UInt8(ascii: "\r"),
              headerValues("content-transfer-encoding", in: part).first?.lowercased() == "binary",
              let contentType = contentType(of: part) else { return false }
        let mediaType = mediaType(of: contentType)
        if mediaType.hasPrefix("text/") { return isAttachment(part, contentType: contentType) }
        return !mediaType.hasPrefix("multipart/") && mediaType != "message/rfc822"
    }

    // MARK: - Content-Transfer-Encoding

    /// A MIME part body as bytes, decoded according to its Content-Transfer-Encoding.
    /// Base64 that does not decode is returned as it is.
    static func decodedTransferData(_ body: Data, encoding: String?) -> Data {
        switch encoding?.lowercased().trimmingCharacters(in: .whitespacesAndNewlines) {
        case "base64":
            return Data(base64Encoded: body, options: .ignoreUnknownCharacters) ?? body
        case "quoted-printable":
            // Quoted-printable is ASCII by definition.
            // swiftlint:disable:next optional_data_string_conversion
            return decodeQuotedPrintableData(String(decoding: body, as: UTF8.self))
        default:
            return body
        }
    }

    /// Decode a quoted-printable encoded body (RFC 2045) into raw bytes.
    /// Decoding to Data first preserves multi-byte UTF-8 sequences (e.g. =C3=A9 → é)
    /// instead of mapping each =XX byte to a separate UnicodeScalar.
    static func decodeQuotedPrintableData(_ s: String) -> Data {
        let bytes = Array(s.utf8)
        var result: [UInt8] = []
        result.reserveCapacity(bytes.count)

        func isHex(_ b: UInt8) -> Bool {
            (48...57).contains(b) || (65...70).contains(b) || (97...102).contains(b)
        }
        func hexVal(_ b: UInt8) -> UInt8 {
            switch b {
            case 48...57:  return b - 48
            case 65...70:  return b - 55
            default:       return b - 87
            }
        }

        var i = 0
        while i < bytes.count {
            if bytes[i] == 61 { // '='
                // soft line break =\r\n
                if i + 2 < bytes.count, bytes[i+1] == 13, bytes[i+2] == 10 { i += 3; continue }
                // soft line break =\n
                if i + 1 < bytes.count, bytes[i+1] == 10 { i += 2; continue }
                // =XX hex pair
                if i + 2 < bytes.count, isHex(bytes[i+1]), isHex(bytes[i+2]) {
                    result.append((hexVal(bytes[i+1]) << 4) | hexVal(bytes[i+2]))
                    i += 3; continue
                }
            }
            result.append(bytes[i])
            i += 1
        }
        return Data(result)
    }

    /// `entity` with its quoted-printable file attachments in base64, at every
    /// level of multipart up to `nestingLimit`; all else stays byte for byte.
    ///
    /// Mail writes the CRLF of a file as "=0D" and a local LF. Signing and SMTP
    /// turn that LF into CRLF, and the receiver decoded CR CR LF. Base64 holds
    /// the file's bytes whatever happens to the line endings. Parts that are
    /// signed or encrypted already must not change.
    static func encodingFilesAsBase64(in entity: Data, depth: Int = 0) -> Data {
        // A part that starts with the blank line has no headers.
        guard depth < nestingLimit, entity.first != UInt8(ascii: "\n"), entity.first != UInt8(ascii: "\r"),
              let headersEnd = endOfHeaders(in: entity) else { return entity }
        let contentType = contentType(of: entity) ?? "text/plain"
        let mediaType = mediaType(of: contentType)
        let body = entity[headersEnd.upperBound...]
        if mediaType.hasPrefix("multipart/") {
            guard mediaType != "multipart/signed", mediaType != "multipart/encrypted",
                  let boundary = parameter("boundary", in: contentType), !boundary.isEmpty else { return entity }
            var out = Data()
            var copied = entity.startIndex
            for part in bodyPartRanges(of: body, boundary: boundary) {
                out.append(entity[copied..<part.lowerBound])
                out.append(encodingFilesAsBase64(in: Data(entity[part]), depth: depth + 1))
                copied = part.upperBound
            }
            return out + entity[copied...]
        }
        let encodingHeader = "Content-Transfer-Encoding"
        let encoding = headerValues(encodingHeader, in: entity).first
        // Quoted-printable is ASCII: anything else could lose bytes when decoded.
        guard encoding?.lowercased() == "quoted-printable", isAttachment(entity, contentType: contentType),
              body.allSatisfy({ $0 < 0x80 }) else { return entity }
        let isCRLF = headersEnd.count == 4
        let eol = isCRLF ? "\r\n" : "\n"
        let headers = removingHeader(encodingHeader, from: Data(entity[..<headersEnd.upperBound]))
        return headers.dropLast(eol.utf8.count) + Data("\(encodingHeader): base64\(eol)\(eol)".utf8)
            + decodedTransferData(body, encoding: encoding).base64EncodedData(
                options: isCRLF ? .lineLength76Characters : [.lineLength76Characters, .endLineWithLineFeed])
    }

    // MARK: - Multipart/signed parser

    /// Canonical CRLF form, byte-wise.
    private static func normalizedToCRLF(_ data: Data) -> Data {
        let cr: UInt8 = 0x0D, lf: UInt8 = 0x0A
        var out = Data()
        out.reserveCapacity(data.count + data.count / 8)
        var index = data.startIndex
        while index < data.endIndex {
            let byte = data[index]
            if byte == cr {
                let next = data.index(after: index)
                out.append(cr); out.append(lf)
                index = (next < data.endIndex && data[next] == lf) ? data.index(after: next) : next
            } else if byte == lf {
                out.append(cr); out.append(lf)
                index = data.index(after: index)
            } else {
                out.append(byte)
                index = data.index(after: index)
            }
        }
        return out
    }

    /// Pull the signed content and the detached signature out of a
    /// multipart/signed message, cut on the boundary of its own Content-Type,
    /// so gpg verifies exactly the part Mail displays.
    ///
    /// Works entirely in bytes. The signed content is fed to `gpg --verify`, so
    /// it has to be exactly the bytes the sender signed — and this ran through
    /// a Swift String, which meant a message whose body is not UTF-8 either
    /// bailed out with no verification at all, or, had the decode been made
    /// lenient, would have had its bytes replaced and reported a valid
    /// signature as invalid. A false alarm on a good signature is worse than
    /// no verdict.
    static func signedParts(of data: Data) -> (signed: Data, signature: Data)? {
        guard let contentType = contentType(of: data),
              mediaType(of: contentType) == "multipart/signed",
              parameter("protocol", in: contentType)?.lowercased() == "application/pgp-signature",
              let boundary = parameter("boundary", in: contentType), !boundary.isEmpty,
              let headersEnd = endOfHeaders(in: data) else { return nil }

        // RFC 1847: exactly two parts, the signed entity and the signature.
        let parts = bodyParts(of: data[headersEnd.upperBound...], boundary: boundary)
        guard parts.count == 2 else { return nil }

        // The signature part: skip its headers, keep the signature.
        let sigPart = parts[1]
        guard let sepRange = endOfHeaders(in: sigPart) else { return nil }
        // The armoured signature is ASCII; a stray byte makes gpg report the
        // signature as bad rather than skipping verification.
        // swiftlint:disable:next optional_data_string_conversion
        let sigBody = String(decoding: sigPart[sepRange.upperBound...], as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !sigBody.isEmpty else { return nil }

        // The signed data is the complete first part, headers included. We
        // sign the CRLF canonical form (RFC 3156 §5); stored messages often
        // use LF, so normalise before verifying.
        //
        // Only the signature's transfer encoding is undone: the sender signed
        // the first part as it is sent. A signature that decodes to nothing is
        // passed on as sent, for gpg to reject.
        let signature = decodedTransferData(
            Data(sigBody.utf8), encoding: headerValues("content-transfer-encoding", in: sigPart).first)
        return (normalizedToCRLF(parts[0]), signature.isEmpty ? Data(sigBody.utf8) : signature)
    }

    /// The parts of a multipart body (RFC 2046 §5.1.1). A delimiter is
    /// "--boundary" at the start of a line followed by nothing but white space,
    /// and the line break before it belongs to the delimiter, not the part;
    /// "--boundary--" closes. The boundary string anywhere else is text.
    static func bodyParts(of body: Data, boundary: String) -> [Data] {
        bodyPartRanges(of: body, boundary: boundary).map { Data(body[$0]) }
    }

    /// Where `bodyParts` are in `body`.
    private static func bodyPartRanges(of body: Data, boundary: String) -> [Range<Data.Index>] {
        let lf: UInt8 = 0x0A, cr: UInt8 = 0x0D, dash: UInt8 = 0x2D
        let delimiter = Data(("--" + boundary).utf8)
        var parts: [Range<Data.Index>] = []
        var partStart: Data.Index?   // nil in the preamble
        var lineStart = body.startIndex
        while lineStart < body.endIndex {
            let newline = body[lineStart...].firstIndex(of: lf)
            var line = body[lineStart..<(newline ?? body.endIndex)]
            if line.last == cr { line = line.dropLast() }
            let next = newline.map { body.index(after: $0) } ?? body.endIndex
            if line.starts(with: delimiter) {
                var rest = line.dropFirst(delimiter.count)
                let closing = rest.starts(with: [dash, dash])
                if closing { rest = rest.dropFirst(2) }
                if rest.allSatisfy({ $0 == 0x20 || $0 == 0x09 }) {
                    if let start = partStart {
                        var end = lineStart
                        if end > start, body[body.index(before: end)] == lf { end = body.index(before: end) }
                        if end > start, body[body.index(before: end)] == cr { end = body.index(before: end) }
                        parts.append(start..<end)
                    }
                    if closing { return parts }
                    partStart = next
                }
            }
            lineStart = next
        }
        // No closing delimiter: the last part runs to the end.
        if let start = partStart, start < body.endIndex { parts.append(start..<body.endIndex) }
        return parts
    }
}

/// The text an HTML part shows, as far as finding an armoured block needs it.
nonisolated private enum HTMLText {

    /// Elements whose content is not shown as text.
    private static let hiddenElements: Set = ["head", "style", "script", "title"]
    /// Elements that start or end a line.
    private static let lineElements: Set = ["br", "p", "div", "pre", "li", "tr", "blockquote"]
    private static let entities = ["nbsp": " ", "amp": "&", "lt": "<", "gt": ">", "quot": "\"", "apos": "'",
                                   "plus": "+", "equals": "=", "sol": "/", "colon": ":", "hyphen": "-",
                                   "Tab": "\t", "NewLine": "\n"]

    /// One pass from start to end: a sender must not be able to make it slow.
    static func text(of html: String) -> String {
        var out = ""
        var hasLineElement = false, isPreformatted = false
        var rest = html[...]
        while let open = rest.firstIndex(of: "<") {
            out += rest[..<open]
            rest = rest[open...]
            if rest.hasPrefix("<!--") {
                rest = rest.range(of: "-->").map { rest[$0.upperBound...] } ?? ""
                continue
            }
            // Not a tag: "I <3 you" is text.
            guard let close = rest.firstIndex(of: ">") else { break }
            let tag = rest[rest.index(after: open)..<close]
            let name = tag.drop { $0 == "/" }.prefix { $0.isLetter || $0.isNumber }.lowercased()
            rest = rest[rest.index(after: close)...]
            if hiddenElements.contains(name), tag.first != "/" {
                rest = rest.range(of: "</" + name, options: .caseInsensitive).map { rest[$0.lowerBound...] } ?? ""
            } else if lineElements.contains(name) {
                // Not a line break yet, to tell it from those in the source.
                out += "\u{2028}"
                hasLineElement = hasLineElement || name != "pre"
                isPreformatted = isPreformatted || name == "pre"
            }
        }
        out += rest
        // Outside <pre>, a line break in the source is a space.
        if hasLineElement, !isPreformatted {
            out = String(out.map { $0 == "\n" || $0 == "\r\n" ? " " : $0 })
        }
        return decodingEntities(in: out).replacingOccurrences(of: "\u{A0}", with: " ")
    }

    private static func decodingEntities(in text: String) -> String {
        var pieces = text.split(separator: "&", omittingEmptySubsequences: false)[...]
        var out = String(pieces.removeFirst())
        for piece in pieces {
            let name = piece.prefix { $0.isLetter || $0.isNumber || $0 == "#" }
            if let character = character(named: name) {
                let rest = piece.dropFirst(name.count)
                out += character + (rest.first == ";" ? rest.dropFirst() : rest)
            } else {
                out += "&" + piece
            }
        }
        return out
    }

    private static func character(named name: Substring) -> String? {
        guard name.first == "#" else { return entities[String(name)] }
        let digits = name.dropFirst()
        let isHex = digits.first == "x" || digits.first == "X"
        return UInt32(isHex ? digits.dropFirst() : digits, radix: isHex ? 16 : 10)
            .flatMap(UnicodeScalar.init).map { String($0) }
    }
}

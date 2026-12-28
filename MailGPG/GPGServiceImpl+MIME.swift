// GPGServiceImpl+MIME.swift
// MailGPG (host app only)

import Foundation
import os
import UniformTypeIdentifiers

extension GPGServiceImpl {

    // MARK: - RFC 2822 / MIME helpers

    /// Decode a quoted-printable encoded string (RFC 2045) into Unicode text.
    func decodeQuotedPrintable(_ s: String) -> String {
        let data = RawMessage.decodeQuotedPrintableData(s)
        // Display fallback after the strict decode failed: show the text with
        // replacement characters rather than nothing.
        // swiftlint:disable:next optional_data_string_conversion
        return String(data: data, encoding: .utf8) ?? String(decoding: data, as: UTF8.self)
    }

    /// Split a raw RFC 2822 message into its header block (as String) and body (as Data).
    /// The separator is the first blank line, CRLF or LF: see `RawMessage.endOfHeaders`,
    /// which the extension's detection shares.
    func splitMessage(_ data: Data) -> (headers: String, body: Data) {
        let splitRange = RawMessage.endOfHeaders(in: data)

        // Decode leniently. A single non-UTF-8 byte anywhere in the header
        // block — a Latin-1 display name in a Received line is enough — used to
        // yield "" here, discarding every header the rest of the pipeline
        // depends on. Headers are ASCII by specification, so substituting
        // replacement characters for stray bytes costs nothing.
        if let r = splitRange {
            // swiftlint:disable:next optional_data_string_conversion
            return (String(decoding: data[..<r.lowerBound], as: UTF8.self),
                    Data(data[r.upperBound...]))
        }
        // swiftlint:disable:next optional_data_string_conversion
        return (String(decoding: data, as: UTF8.self), Data())
    }

    /// Detect whether a string uses CRLF or LF line endings.
    func lineEnding(in text: String) -> String {
        text.contains("\r\n") ? "\r\n" : "\n"
    }

    /// Split a header block into lines, stripping any trailing CR from each line.
    private func headerLines(from headers: String) -> [String] {
        headers.components(separatedBy: "\n")
            .map { $0.hasSuffix("\r") ? String($0.dropLast()) : $0 }
            // Drop empty entries. A header block contains no empty lines by
            // definition — an empty line is what ends it — so any that appear
            // here come from a leading or trailing newline on the input.
            // Keeping them put a blank line into the output of setHeader, and a
            // blank line terminates the header block: everything after it,
            // including the header just written, silently became body.
            // A whitespace-only line is a fold continuation and is kept.
            .filter { !$0.isEmpty }
    }

    /// Remove a named header (and any folded continuation lines) from a header block.
    /// Preserves the original line ending style.
    func removeHeader(_ name: String, from headers: String) -> String {
        let eol = lineEnding(in: headers)
        let lines = headerLines(from: headers)
        let prefix = name.lowercased() + ":"
        var out: [String] = []
        var skipping = false
        for line in lines {
            if line.lowercased().hasPrefix(prefix) {
                skipping = true
            } else if skipping && (line.hasPrefix(" ") || line.hasPrefix("\t")) {
                // continuation of the removed header — skip
            } else {
                skipping = false
                out.append(line)
            }
        }
        return out.joined(separator: eol)
    }

    /// Replace (or append) a named header in a block of RFC 2822 headers.
    /// Handles folded (multi-line) header values by skipping continuation lines.
    /// Preserves the original line ending style.
    func setHeader(_ name: String, to value: String, in headers: String) -> String {
        let eol = lineEnding(in: headers)
        let lines = headerLines(from: headers)
        let prefix = name.lowercased() + ":"
        var out: [String] = []
        var replaced = false
        var skipContinuation = false

        for line in lines {
            if line.lowercased().hasPrefix(prefix) {
                if !replaced {
                    out.append("\(name): \(value)")
                    replaced = true
                }
                skipContinuation = true
            } else if skipContinuation && (line.hasPrefix(" ") || line.hasPrefix("\t")) {
                // fold continuation of the header we just replaced — drop it
            } else {
                skipContinuation = false
                out.append(line)
            }
        }
        if !replaced { out.append("\(name): \(value)") }
        return out.joined(separator: eol)
    }

    /// The Content-* fields of a header block except Content-Type, each with
    /// its continuation lines. They describe the body (RFC 2045 §9), so they
    /// belong to the part that holds it: left on an encrypted message, a
    /// Content-Disposition shows the file name of a mail that is one attachment.
    private func contentFields(in headers: String) -> [(name: String, lines: [String])] {
        var fields: [(name: String, lines: [String])] = []
        var inContentField = false
        for line in headerLines(from: headers) {
            if line.hasPrefix(" ") || line.hasPrefix("\t") {
                if inContentField { fields[fields.count - 1].lines.append(line) }
                continue
            }
            let name = String(line.prefix { $0 != ":" }).lowercased()
            inContentField = name.hasPrefix("content-") && name != "content-type"
            if inContentField { fields.append((name, [line])) }
        }
        return fields
    }

    /// Whether a decrypted text's first block is MIME headers, not a paragraph
    /// that mentions one: every line is a field (`Name: value`) or continues
    /// one, and at least one field is a Content-* field. Content-Type itself can
    /// be missing, which means text/plain (RFC 2045 §5.2).
    private func isMIMEHeaderBlock(_ block: String) -> Bool {
        var hasContentField = false
        for (index, line) in headerLines(from: block).enumerated() {
            if index > 0, line.hasPrefix(" ") || line.hasPrefix("\t") { continue }
            // A field name is printable ASCII without spaces (RFC 5322 §2.2).
            guard let colon = line.firstIndex(of: ":"), colon > line.startIndex,
                  line[..<colon].utf8.allSatisfy({ (0x21...0x7E).contains($0) }) else { return false }
            if line.lowercased().hasPrefix("content-") { hasContentField = true }
        }
        return hasContentField
    }

    // MARK: - PGP/MIME builders (RFC 3156)

    /// Build a self-contained inner MIME entity from the original message's
    /// Content-* headers and body. This is what gets
    /// encrypted — so when the recipient decrypts, the output starts with MIME
    /// headers and can be parsed correctly. Without this, multipart/alternative
    /// bodies (text + html) lose their Content-Type wrapper and recipients see
    /// raw MIME boundary text.
    func buildInnerMIMEEntity(rawHeaders: String, body: Data) -> Data {
        let origCT  = foldedHeaderValue("content-type", in: rawHeaders)
                   ?? "text/plain; charset=utf-8"

        // Protected headers (the "Memory Hole" convention, as implemented by
        // Thunderbird, Proton and OpenKeychain): the real Subject travels inside
        // the encrypted entity, and the outer one becomes a placeholder that
        // buildEncryptedMessage writes. The protected-headers parameter is the
        // marker receiving clients look for; clients that don't know it ignore
        // the parameter and show the inner Subject as ordinary header text.
        let subject = protectSubject ? foldedHeaderValue("subject", in: rawHeaders) : nil

        var entity = "Content-Type: \(origCT)"
        if subject != nil { entity += "; protected-headers=\"v1\"" }
        entity += "\r\n"
        for line in contentFields(in: rawHeaders).flatMap(\.lines) { entity += line + "\r\n" }
        if let subject {
            entity += "Subject: \(subject)\r\n"
        }
        entity += "\r\n"

        // The body is appended as raw bytes. Decoding it to a String first
        // returned nil for any non-UTF-8 charset and the `?? ""` that followed
        // encrypted an empty body — the outgoing twin of the bug that made
        // received mail appear blank.
        var entityData = Data(entity.utf8)
        entityData.append(body)
        // A receiver may turn the decrypted LF into CRLF, as
        // reconstructDecryptedMessage does.
        return RawMessage.encodingFilesAsBase64(in: entityData)
    }

    /// Build the first MIME body part for a multipart/signed message — the content
    /// that gets signed with `gpg --detach-sign`. RFC 3156 §5: the signature covers
    /// the complete first MIME part (headers + blank line + body), not just the body.
    /// Returns bytes, not a String: this is the exact content the detached
    /// signature is computed over, so it has to survive a body in any charset
    /// untouched. Round-tripping it through String either lost the body
    /// entirely or re-encoded it, and a signature over re-encoded bytes does
    /// not verify against what the recipient receives. Only file attachments
    /// change, before signing: `RawMessage.encodingFilesAsBase64`.
    func buildSignedPart(rawHeaders: String, body: Data) -> Data {
        let eol = lineEnding(in: rawHeaders)
        let origCT  = foldedHeaderValue("content-type", in: rawHeaders)
                   ?? "text/plain; charset=utf-8"

        var part = "Content-Type: \(origCT)" + eol
        for line in contentFields(in: rawHeaders).flatMap(\.lines) { part += line + eol }
        part += eol
        var partData = Data(part.utf8)
        partData.append(body)
        return RawMessage.encodingFilesAsBase64(in: partData)
    }

    /// `micalg` names the hash the signature was made with: `micalg(fromSignStatus:)`.
    func buildSignedMessage(original: Data, signedPart: Data, signature: Data, micalg: String) -> Data {
        let boundary = "MailGPGSig_\(UUID().uuidString.replacingOccurrences(of: "-", with: ""))"
        let (rawHeaders, _) = splitMessage(original)

        // Detect line ending style from the original message — Mail.app uses LF (\n),
        // not CRLF (\r\n). Returning mismatched line endings crashes Mail's MIME parser.
        let eol = lineEnding(in: rawHeaders)

        // MEEncodedOutgoingMessage.rawData must be a complete RFC 2822 message.
        // Strategy: start with the original envelope headers and:
        //   1. Replace Content-Type with our multipart/signed type (and new boundary).
        //   2. Remove the other Content-* headers from the top level (they now live
        //      inside the first signed sub-part).
        //   3. Strip our internal X-Mailgpg-* headers so they don't appear in the wire msg.
        //   4. Ensure MIME-Version: 1.0 is present.
        var headers = setHeader(
            "Content-Type",
            to: "multipart/signed; micalg=\"\(micalg)\";" +
                " protocol=\"application/pgp-signature\"; boundary=\"\(boundary)\"",
            in: rawHeaders)
        for field in contentFields(in: headers) { headers = removeHeader(field.name, from: headers) }
        headers = removeHeader("x-mailgpg-sign",      from: headers)
        headers = removeHeader("x-mailgpg-encrypt",   from: headers)
        headers = removeHeader("x-mailgpg-sessionid", from: headers)
        // The Subject stays visible even with protectSubject on: a signed-only
        // message has no encrypted entity to carry the real one.
        if foldedHeaderValue("mime-version", in: headers) == nil {
            headers += eol + "MIME-Version: 1.0"
        }

        // Assemble the full RFC 2822 message: updated headers + blank line + MIME body.
        // The signedPart is placed byte-for-byte as the first MIME part — this is the
        // exact content the detached signature was computed over.
        var mime = Data((headers + eol + eol + "--\(boundary)" + eol).utf8)
        mime.append(signedPart)                       // byte-for-byte what was signed
        mime.append(Data(eol.utf8))
        mime.append(Data(("--\(boundary)" + eol +
            "Content-Type: application/pgp-signature; name=\"signature.asc\"" + eol +
            "Content-Disposition: attachment; filename=\"signature.asc\"" + eol +
            eol).utf8))
        mime.append(signature)                        // ASCII armour
        mime.append(Data((eol + "--\(boundary)--" + eol).utf8))

        log.info("buildSignedMessage: eol=\(eol == "\r\n" ? "CRLF" : "LF") signedPartLen=\(signedPart.count) sigLen=\(signature.count) totalLen=\(mime.count)")
        return mime
    }

    /// Wrap original message in a PGP/MIME multipart/encrypted envelope.
    ///
    /// Structure (RFC 3156 §4):
    ///   Content-Type: multipart/encrypted;
    ///                 protocol="application/pgp-encrypted"
    ///   --BOUNDARY
    ///   Content-Type: application/pgp-encrypted
    ///   Version: 1
    ///   --BOUNDARY
    ///   Content-Type: application/octet-stream
    ///   <encrypted payload>
    ///   --BOUNDARY--
    func buildEncryptedMessage(original: Data, encrypted: Data) -> Data {
        let boundary = "MailGPGEnc_\(UUID().uuidString.replacingOccurrences(of: "-", with: ""))"
        let (rawHeaders, _) = splitMessage(original)
        let eol = lineEnding(in: rawHeaders)

        // Build full RFC 2822 message with updated envelope headers.
        var headers = setHeader(
            "Content-Type",
            to: "multipart/encrypted;" +
                " protocol=\"application/pgp-encrypted\"; boundary=\"\(boundary)\"",
            in: rawHeaders)
        for field in contentFields(in: headers) { headers = removeHeader(field.name, from: headers) }
        headers = removeHeader("x-mailgpg-sign",      from: headers)
        headers = removeHeader("x-mailgpg-encrypt",   from: headers)
        headers = removeHeader("x-mailgpg-sessionid", from: headers)
        // The real Subject is inside the encrypted entity; replace the visible
        // one with the placeholder our own decoder (and Thunderbird's, and
        // Proton's) recognises. Only when there was a Subject to protect.
        if protectSubject, foldedHeaderValue("subject", in: headers) != nil {
            headers = setHeader("Subject", to: "...", in: headers)
        }
        if foldedHeaderValue("mime-version", in: headers) == nil {
            headers += eol + "MIME-Version: 1.0"
        }

        // Build MIME using Data concatenation to avoid creating multi-MB
        // intermediate String copies (String + on large strings is O(n) per op).
        var result = Data()
        let eolBytes = Data(eol.utf8)
        result.append(Data(headers.utf8))
        result.append(eolBytes)
        result.append(eolBytes)
        result.append(Data("--\(boundary)".utf8)); result.append(eolBytes)
        result.append(Data("Content-Type: application/pgp-encrypted".utf8)); result.append(eolBytes)
        result.append(Data("Content-Disposition: attachment".utf8)); result.append(eolBytes)
        result.append(eolBytes)
        result.append(Data("Version: 1".utf8)); result.append(eolBytes)
        result.append(eolBytes)
        result.append(Data("--\(boundary)".utf8)); result.append(eolBytes)
        result.append(Data("Content-Type: application/octet-stream; name=\"encrypted.asc\"".utf8)); result.append(eolBytes)
        result.append(Data("Content-Disposition: inline; filename=\"encrypted.asc\"".utf8)); result.append(eolBytes)
        result.append(eolBytes)
        result.append(encrypted)
        result.append(eolBytes)
        result.append(Data("--\(boundary)--".utf8)); result.append(eolBytes)
        return result
    }

    /// Rewrite a Content-Type's charset parameter to utf-8, adding it when the
    /// header did not carry one.
    func withCharsetUTF8(_ contentType: String) -> String {
        guard let range = contentType.range(of: "charset=", options: .caseInsensitive) else {
            return contentType + "; charset=utf-8"
        }
        let rest = contentType[range.upperBound...]
        let valueEnd: String.Index
        if rest.first == "\"" {
            let afterQuote = rest.index(after: rest.startIndex)
            valueEnd = rest[afterQuote...].firstIndex(of: "\"").map { rest.index(after: $0) }
                    ?? rest.endIndex
        } else {
            valueEnd = rest.firstIndex(where: { ";,\r\n \t".contains($0) }) ?? rest.endIndex
        }
        return String(contentType[..<range.lowerBound]) + "charset=utf-8" + String(rest[valueEnd...])
    }

    /// Extract a header value from a block of RFC 2822 headers, collecting
    /// folded (multi-line) continuation lines.
    func foldedHeaderValue(_ name: String, in headers: String) -> String? {
        let lines = headerLines(from: headers)
        let prefix = name.lowercased() + ":"
        var result: String? = nil
        for (i, line) in lines.enumerated() {
            if let current = result {
                if line.hasPrefix(" ") || line.hasPrefix("\t") {
                    result = current + " " + line.trimmingCharacters(in: .whitespaces)
                } else {
                    break
                }
            } else if line.lowercased().hasPrefix(prefix) {
                result = String(line.dropFirst(prefix.count)).trimmingCharacters(in: .whitespaces)
                // peek at the next line for continuations
                if i + 1 < lines.count,
                   lines[i + 1].hasPrefix(" ") || lines[i + 1].hasPrefix("\t") {
                    continue  // will be picked up in the next iteration
                }
                break
            }
        }
        return result
    }

    // MARK: - Inline PGP helpers

    /// The parameters of a MIME header value by lowercased name, unquoted; the
    /// first of two with the same name wins.
    /// e.g. "multipart/alternative; boundary=\"ABC\"" → ["boundary": "ABC"]
    private func headerParameters(in headerValue: String) -> [String: String] {
        var pieces = [""]
        var inQuotes = false, escaped = false
        // Scalars, not Characters: a combining accent after a quote would hide it.
        for scalar in headerValue.unicodeScalars {
            if escaped {
                escaped = false
            } else if inQuotes, scalar == "\\" {
                escaped = true
                continue
            } else if scalar == "\"" {
                inQuotes.toggle()
                continue
            } else if !inQuotes, scalar == ";" {
                pieces.append("")
                continue
            }
            pieces[pieces.count - 1].unicodeScalars.append(scalar)
        }
        var parameters: [String: String] = [:]
        for piece in pieces {
            let pair = piece.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            // The last word: some senders leave out the ";" before a parameter.
            guard pair.count == 2, let name = pair[0].split(whereSeparator: \.isWhitespace).last?.lowercased(),
                  parameters[name] == nil else { continue }
            parameters[name] = pair[1].trimmingCharacters(in: .whitespaces)
        }
        return parameters
    }

    /// A file name parameter, decoded. `name*=` and its continuations
    /// (`name*0*=`, `name*1=`, RFC 2231) win over the plain `name=`, which old
    /// clients get as a fallback; encoded words (RFC 2047) are not allowed in
    /// a parameter, but common.
    private func fileNameParameter(_ name: String, in headerValue: String) -> String? {
        let parameters = headerParameters(in: headerValue)
        var segments: [(text: String, isEncoded: Bool)] = []
        if let text = parameters[name + "*"] {
            segments = [(text, true)]
        } else {
            while true {
                let key = "\(name)*\(segments.count)"
                if let text = parameters[key + "*"] {
                    segments.append((text, true))
                } else if let text = parameters[key] {
                    segments.append((text, false))
                } else {
                    break
                }
            }
        }
        guard let first = segments.first else { return parameters[name].map(IncomingMessage.decodeMIMEWords) }
        guard first.isEncoded else { return IncomingMessage.decodeMIMEWords(segments.map(\.text).joined()) }

        // charset'language'text, in the first segment only.
        var charset = "utf-8"
        let fields = first.text.split(separator: "'", maxSplits: 2, omittingEmptySubsequences: false)
        if fields.count == 3 {
            charset = String(fields[0])
            segments[0].text = String(fields[2])
        }
        // Joined as bytes: a character can be split between two segments.
        let bytes = segments.map { $0.isEncoded ? percentDecoded($0.text) : Data($0.text.utf8) }
        return IncomingMessage.decode(Data(bytes.joined()), charset: charset)
    }

    /// The bytes of a percent-encoded text, in any charset; a "%" without two
    /// hex digits stays.
    private func percentDecoded(_ text: String) -> Data {
        var out = Data()
        var rest = Data(text.utf8)[...]
        while let byte = rest.popFirst() {
            let digits = rest.prefix(2).compactMap { Character(UnicodeScalar($0)).hexDigitValue }
            if byte == UInt8(ascii: "%"), digits.count == 2 {
                out.append(UInt8(digits[0] * 16 + digits[1]))
                rest = rest.dropFirst(2)
            } else {
                out.append(byte)
            }
        }
        return out
    }

    /// Decode a MIME part body according to its Content-Transfer-Encoding.
    private func decodedTransferBody(_ body: String, encoding: String?) -> String {
        switch encoding?.lowercased().trimmingCharacters(in: .whitespacesAndNewlines) {
        case "quoted-printable":
            return decodeQuotedPrintable(body)
        case "base64":
            guard let data = Data(base64Encoded: body, options: .ignoreUnknownCharacters) else { return body }
            // Lenient, as in `textPlainParts`.
            // swiftlint:disable:next optional_data_string_conversion
            return String(decoding: data, as: UTF8.self)
        default:
            return body
        }
    }

    /// Normalize all line endings in text to the given style.
    /// Normalise line endings in raw bytes, without going through String.
    ///
    /// The decrypted body can be in any charset the sender chose. Decoding it
    /// to normalise would either fail outright — losing the body — or silently
    /// re-encode it into bytes its own declared charset no longer describes.
    func normalizeLineEndings(in data: Data, to eol: String) -> Data {
        let cr: UInt8 = 0x0D, lf: UInt8 = 0x0A
        let eolBytes = Data(eol.utf8)
        var out = Data()
        out.reserveCapacity(data.count + data.count / 8)
        var index = data.startIndex
        while index < data.endIndex {
            let byte = data[index]
            if byte == cr {
                let next = data.index(after: index)
                out.append(eolBytes)
                index = (next < data.endIndex && data[next] == lf) ? data.index(after: next) : next
            } else if byte == lf {
                out.append(eolBytes)
                index = data.index(after: index)
            } else {
                out.append(byte)
                index = data.index(after: index)
            }
        }
        return out
    }

    private func normalizeLineEndings(in text: String, to eol: String) -> String {
        let lf = text.replacingOccurrences(of: "\r\n", with: "\n")
        return eol == "\r\n" ? lf.replacingOccurrences(of: "\n", with: "\r\n") : lf
    }

    /// Find the range of the first inline PGP block in a decoded body string.
    private func inlinePGPRange(in body: String) -> Range<String.Index>? {
        guard let start = body.range(of: "-----BEGIN PGP MESSAGE-----"),
              let end = body.range(of: "-----END PGP MESSAGE-----",
                                   range: start.lowerBound..<body.endIndex)
        else { return nil }
        return start.lowerBound..<end.upperBound
    }

    /// Find the text/plain part in a message, decode its content-transfer-encoding,
    /// and return the envelope headers, part content-type, and decoded body text.
    /// Looks at every level of multipart up to `RawMessage.nestingLimit`
    /// (mixed > alternative is what most clients send) and takes the first
    /// text/plain part holding an inline PGP block, or else the first
    /// text/plain part. An attachment's block does not count beside the message's
    /// own text: see `RawMessage.inlineArmorSource`.
    private func findTextPlainBody(in message: Data) -> (envelopeHeaders: String, contentType: String, decodedBody: String)? {
        let parts = textPlainParts(in: RawMessage.inlineArmorSource(in: message) ?? message)
        guard let part = parts.first(where: { inlinePGPRange(in: $0.decodedBody) != nil }) ?? parts.first
        else { return nil }
        return (splitMessage(message).headers, part.contentType, part.decodedBody)
    }

    /// Every text/plain part of a MIME entity within `RawMessage.nestingLimit`,
    /// depth first, with its content-type and decoded body.
    private func textPlainParts(in entity: Data, depth: Int = 0) -> [(contentType: String, decodedBody: String)] {
        guard depth < RawMessage.nestingLimit else { return [] }
        let (headers, bodyData) = splitMessage(entity)
        let ct = foldedHeaderValue("content-type", in: headers) ?? "text/plain; charset=utf-8"
        if RawMessage.mediaType(of: ct).hasPrefix("multipart/") {
            guard let boundary = headerParameters(in: ct)["boundary"] else { return [] }
            return RawMessage.bodyParts(of: bodyData, boundary: boundary)
                .flatMap { textPlainParts(in: $0, depth: depth + 1) }
        }
        guard ct.lowercased().hasPrefix("text/plain") else { return [] }
        let cte = foldedHeaderValue("content-transfer-encoding", in: headers)
        // Lenient: the armour is ASCII, and text in another charset beside it
        // must not hide it.
        // swiftlint:disable:next optional_data_string_conversion
        let body = String(decoding: bodyData, as: UTF8.self)
        return [(ct, decodedTransferBody(body, encoding: cte))]
    }

    /// Extract the raw PGP ciphertext from an incoming message so GPG can decrypt it.
    /// Handles both multipart/encrypted (RFC 3156) and inline PGP.
    ///
    /// Text is decoded leniently rather than bailing out: a message carrying any
    /// non-UTF-8 byte anywhere, such as a Latin-1 display name, can still be
    /// decrypted. The PGP armour is ASCII, so replacement characters elsewhere
    /// cannot move the block boundaries. The encrypted part of
    /// multipart/encrypted can be binary, so its bytes stay as they are.
    func extractPGPPayload(from data: Data) -> Data {
        // ── multipart/encrypted (RFC 3156) ───────────────────────────────────
        let (headers, messageBody) = splitMessage(data)
        if let ct = foldedHeaderValue("content-type", in: headers),
           ct.lowercased().contains("multipart/encrypted"),
           let boundary = headerParameters(in: ct)["boundary"] {
            // The version part, then the encrypted part.
            let parts = RawMessage.bodyParts(of: messageBody, boundary: boundary)
            if parts.count >= 2 {
                let encPart = parts[1]
                // A part without headers starts with the blank line; the
                // armour's own blank line after BEGIN does not end headers.
                for blankLine in ["\n", "\r\n"] where encPart.starts(with: Data(blankLine.utf8)) {
                    return Data(encPart.dropFirst(blankLine.utf8.count))
                }
                if RawMessage.endOfHeaders(in: encPart) != nil {
                    let (partHeaders, body) = splitMessage(encPart)
                    return RawMessage.decodedTransferData(body, encoding: foldedHeaderValue(
                        "content-transfer-encoding", in: partHeaders))
                }
            }
        }

        // ── inline PGP ──────────────────────────────────────────────────────
        // Try MIME-aware extraction first (decodes CTE, finds text/plain part)
        if let (_, _, decodedBody) = findTextPlainBody(in: data),
           let range = inlinePGPRange(in: decodedBody) {
            return String(decodedBody[range]).data(using: .utf8) ?? data
        }

        // PGP/MIME in another multipart: Exchange changes the type to
        // multipart/mixed, and can send the encrypted part in base64.
        let armorSource = RawMessage.inlineArmorSource(in: data) ?? data
        if let part = pgpMIMECiphertextPart(in: armorSource) {
            let (partHeaders, body) = splitMessage(part)
            return RawMessage.decodedTransferData(body, encoding: foldedHeaderValue("content-transfer-encoding", in: partHeaders))
        }

        // An HTML part that shows nothing but the block, in any encoding.
        if let armor = RawMessage.loneArmor(in: armorSource) {
            return Data(armor.utf8)
        }

        // Fallback: raw search, e.g. for a block in an HTML part with other text
        // Lenient, as above.
        // swiftlint:disable:next optional_data_string_conversion
        let source = String(decoding: armorSource, as: UTF8.self)
        if let range = inlinePGPRange(in: source) {
            return Data(source[range].utf8)
        }

        return data
    }

    /// The encrypted part of PGP/MIME, headers included: the first one after the
    /// version part that holds an OpenPGP message. Nil when `entity` is not a
    /// multipart with those two. The multipart's own type does not count.
    private func pgpMIMECiphertextPart(in entity: Data) -> Data? {
        guard let contentType = RawMessage.contentType(of: entity), RawMessage.mediaType(of: contentType).hasPrefix("multipart/"),
              let boundary = RawMessage.parameter("boundary", in: contentType), !boundary.isEmpty,
              let headersEnd = RawMessage.endOfHeaders(in: entity) else { return nil }
        let parts = RawMessage.bodyParts(of: entity[headersEnd.upperBound...], boundary: boundary)
        guard let version = parts.firstIndex(where: RawMessage.isVersionPart) else { return nil }
        return parts[(version + 1)...].first(where: RawMessage.holdsCiphertext)
    }

    /// The attachments of an inline-PGP message that are encrypted on their
    /// own, the way Enigmail sends them: parts named `*.pgp`, `*.gpg`, or
    /// `*.asc` holding an armoured message, within `RawMessage.nestingLimit`.
    /// Returns each one's name without that suffix and its OpenPGP bytes.
    /// `excluding` is the body's own block, which is not an attachment even
    /// when its part has a file name.
    func encryptedAttachments(in message: Data, excluding body: Data,
                              depth: Int = 0) -> [(filename: String, payload: Data)] {
        guard depth < RawMessage.nestingLimit, !RawMessage.isMIMEEncrypted(message) else { return [] }
        let (headers, bodyData) = splitMessage(message)
        let ct = foldedHeaderValue("content-type", in: headers) ?? "text/plain"
        if RawMessage.mediaType(of: ct).hasPrefix("multipart/") {
            guard let boundary = headerParameters(in: ct)["boundary"] else { return [] }
            return RawMessage.bodyParts(of: bodyData, boundary: boundary)
                .flatMap { encryptedAttachments(in: $0, excluding: body, depth: depth + 1) }
        }
        let disposition = foldedHeaderValue("content-disposition", in: headers) ?? ""
        guard let name = fileNameParameter("filename", in: disposition) ?? fileNameParameter("name", in: ct),
              let suffix = [".pgp", ".gpg", ".asc"].first(where: { name.lowercased().hasSuffix($0) })
        else { return [] }
        let payload = RawMessage.decodedTransferData(bodyData, encoding: foldedHeaderValue("content-transfer-encoding", in: headers))
        // An .asc file is as often a key or a detached signature.
        if suffix == ".asc", payload.range(of: Data("-----BEGIN PGP MESSAGE-----".utf8)) == nil { return [] }
        if !body.isEmpty, payload.range(of: body) != nil { return [] }
        let filename = String(name.dropLast(suffix.count))
        return [(filename.isEmpty ? "attachment" : filename, payload)]
    }

    /// The part headers of a decrypted attachment. The name came from the
    /// sender: a quote or a line break in it would end the parameter or the
    /// header, so those are left out, and anything but plain ASCII is
    /// percent-encoded (RFC 2231).
    private func attachmentHeaders(_ filename: String, eol: String) -> String {
        // Scalars, not Characters: "\r\n" is one Character, and so is a quote
        // with a combining accent.
        let name = String(String.UnicodeScalarView(filename.unicodeScalars.filter {
            $0 != "\"" && $0 != "\\" && $0.properties.generalCategory != .control
        }))
        let type = UTType(filenameExtension: (name as NSString).pathExtension)?.preferredMIMEType
            ?? "application/octet-stream"
        var value = "=\"\(name)\""
        // "=?" would be read as an encoded word.
        if !name.utf8.allSatisfy({ $0 < 0x80 }) || name.contains("=?") {
            let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
            value = "*=utf-8''" + (name.addingPercentEncoding(withAllowedCharacters: unreserved) ?? "attachment")
        }
        return "Content-Type: \(type); name\(value)" + eol
            + "Content-Disposition: attachment; filename\(value)" + eol
            + "Content-Transfer-Encoding: base64"
    }

    /// The decrypted text of an inline block. Many senders encrypt UTF-8
    /// whatever the headers say, so valid UTF-8 is read as that. Otherwise the
    /// armour's `Charset:` (RFC 9580 6.2.2.4), which describes the encrypted
    /// text, wins over the charset of the part around it. ISO-2022 text is 7-bit
    /// and so always valid UTF-8 too: its escape character tells it apart.
    private func inlineText(_ plaintext: Data, armor: String, partContentType: String) -> String {
        let armorHeaders = splitMessage(Data(armor.utf8)).headers
        let charsets = [foldedHeaderValue("charset", in: armorHeaders),
                        headerParameters(in: partContentType)["charset"]].compactMap { $0 }
        if plaintext.contains(0x1B), plaintext.allSatisfy({ $0 < 0x80 }) {
            // ISO-2022-JP or its alias csISO2022JP. Other charsets misread
            // 7-bit text: UTF-16 as other characters, Shift_JIS "\" as "¥".
            for charset in charsets where charset.contains("2022") {
                if let text = IncomingMessage.strictlyDecode(plaintext, charset: charset) { return text }
            }
        }
        if let text = String(data: plaintext, encoding: .utf8) { return text }
        for charset in charsets {
            if let text = IncomingMessage.strictlyDecode(plaintext, charset: charset) { return text }
        }
        // No charset fits: most of the text is better than none.
        // swiftlint:disable:next optional_data_string_conversion
        return String(decoding: plaintext, as: UTF8.self)
    }

    /// Reconstruct a complete RFC 2822 message from the outer encrypted envelope
    /// and the decrypted payload. `MEDecodedMessage` requires a full RFC 2822
    /// message, not just the raw decrypted bytes.
    ///
    /// We handle three cases:
    ///  • Inline PGP: the original message contains a PGP block embedded in a
    ///    text/plain body (possibly inside multipart/alternative). The message
    ///    becomes the decrypted text, followed by `attachments` in a
    ///    multipart/mixed when there are any.
    ///  • Full inner MIME entity (RFC 3156-compliant, used by Thunderbird etc.):
    ///    the decrypted bytes start with MIME headers (e.g. Content-Type:) followed
    ///    by a blank line and the body. We extract those headers and use them.
    ///  • Body-only (used by our own outgoing messages):
    ///    the decrypted bytes are the raw body with no headers. We default to
    ///    text/plain and use the raw bytes as the body.
    func reconstructDecryptedMessage(original: Data, plaintext: Data,
                                     attachments: [(filename: String, data: Data)] = []) -> Data {
        // ── inline PGP: the decrypted text alone ──
        // Text around the block is neither encrypted nor signed, but shown
        // with it, it took on the block's lock and signer: anyone could wrap a
        // ciphertext Alice once sent in their own words. It stays in the raw
        // source, and so does every part that was not encrypted on its own.
        if let (envHeaders, partCT, decodedBody) = findTextPlainBody(in: original),
           let block = inlinePGPRange(in: decodedBody) {
            log.info("decrypt: rebuilt inline PGP message as text/plain")
            let eol = lineEnding(in: envHeaders)

            var headers = removeHeader("content-type", from: envHeaders)
            headers = removeHeader("content-transfer-encoding", from: headers)
            headers = removeHeader("x-mailgpg-sessionid", from: headers)
            // This branch rebuilds the body as a Swift String and emits UTF-8,
            // so the Content-Type has to say UTF-8. Carrying the original
            // charset forward labelled our UTF-8 bytes as something else, which
            // renders as mojibake the moment the message contains a non-ASCII
            // character.
            let textHeaders = "Content-Type: " + withCharsetUTF8(partCT) + eol
                + "Content-Transfer-Encoding: 8bit"
            let text = inlineText(plaintext, armor: String(decodedBody[block]), partContentType: partCT)
            let normalizedBody = normalizeLineEndings(in: text, to: eol)
            var body = Data(normalizedBody.utf8)
            if attachments.isEmpty {
                headers = setHeader("Content-Type", to: withCharsetUTF8(partCT), in: headers)
                headers = setHeader("Content-Transfer-Encoding", to: "8bit", in: headers)
            } else {
                let boundary = "MailGPG-" + UUID().uuidString
                headers = setHeader("Content-Type", to: "multipart/mixed; boundary=\"\(boundary)\"", in: headers)
                body = Data(("--" + boundary + eol + textHeaders + eol + eol + normalizedBody + eol).utf8)
                for attachment in attachments {
                    body.append(Data(("--" + boundary + eol + attachmentHeaders(attachment.filename, eol: eol)
                                      + eol + eol).utf8))
                    body.append(Data(attachment.data.base64EncodedString(options: .lineLength76Characters)
                        .replacingOccurrences(of: "\r\n", with: eol).utf8))
                    body.append(Data(eol.utf8))
                }
                body.append(Data(("--" + boundary + "--" + eol).utf8))
                log.info("decrypt: kept \(attachments.count) decrypted attachment(s)")
            }
            if foldedHeaderValue("mime-version", in: headers) == nil {
                headers += eol + "MIME-Version: 1.0"
            }
            var message = Data((headers + eol + eol).utf8)
            message.append(body)
            return message
        }

        // ── multipart/encrypted (RFC 3156) ───────────────────────────────────
        let (outerHeaders, _) = splitMessage(original)
        let eol = lineEnding(in: outerHeaders)

        var contentType = "text/plain; charset=utf-8"
        var innerFields: [(name: String, lines: [String])] = []
        var subject: String? = nil
        // The body stays as bytes from here on. Headers are ASCII and safe to
        // treat as text; the body is whatever charset the sender declared, and
        // round-tripping it through String would corrupt it even when it did
        // not lose it outright.
        var entityBody: Data?

        // Check whether the decrypted content is itself a complete MIME entity.
        // Its headers end at the first blank line, CRLF or LF: an entity with
        // LF headers can carry CRLF content in its body.
        if let separator = RawMessage.endOfHeaders(in: plaintext) {
            // Headers are ASCII by specification: a stray byte must not hide them.
            // swiftlint:disable:next optional_data_string_conversion
            let innerHeaders = String(decoding: plaintext[..<separator.lowerBound], as: UTF8.self)
            if isMIMEHeaderBlock(innerHeaders) {
                if let ct = foldedHeaderValue("content-type", in: innerHeaders) {
                    contentType = ct
                }
                innerFields = contentFields(in: innerHeaders)
                subject = foldedHeaderValue("subject", in: innerHeaders)
                let entity = RawMessage.normalizingLineEndings(in: plaintext) { normalizeLineEndings(in: $0, to: eol) }
                entityBody = splitMessage(entity).body
                log.info("decrypt: inner MIME entity detected")
            }
        }

        // Build the reconstructed RFC 2822 message using the outer envelope headers,
        // replacing the multipart/encrypted wrapper with the decrypted content type.
        var headers = removeHeader("content-type", from: outerHeaders)
        headers = removeHeader("content-transfer-encoding", from: headers)
        headers = removeHeader("x-mailgpg-sessionid", from: headers)
        headers = setHeader("Content-Type", to: contentType, in: headers)
        // An outer field the inside lacks stays: mail sent by earlier versions
        // has the attachment's file name only there.
        for field in innerFields { headers = removeHeader(field.name, from: headers) }
        for line in innerFields.flatMap(\.lines) { headers += eol + line }
        if let subject {
            headers = removeHeader("subject", from: headers)
            headers = setHeader("Subject", to: subject, in: headers)
        }
        if foldedHeaderValue("mime-version", in: headers) == nil {
            headers += eol + "MIME-Version: 1.0"
        }

        // Normalize the body to the same line-ending style as the outer headers so
        // the reconstructed message has consistent endings. A mismatch (e.g. LF outer
        // headers + CRLF body from GPG output) lets splitMessage() find a \r\n\r\n
        // inside the quoted body when a reply is composed, corrupting the header split.
        // Binary files in a MIME entity keep their bytes.
        let normalizedBody = entityBody ?? normalizeLineEndings(in: plaintext, to: eol)

        var fullMessage = Data((headers + eol + eol).utf8)
        fullMessage.append(normalizedBody)
        log.info("decrypt: reconstructed \(fullMessage.count) bytes (plaintext was \(plaintext.count) bytes)")
        return fullMessage
    }
}

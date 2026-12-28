// EncryptedAttachmentTests.swift
// MailGPGTests – readable mail with an encrypted attachment or a forwarded
// encrypted mail stays as it is; mail that is itself encrypted is decrypted.

import XCTest
@testable import MailGPG

final class EncryptedAttachmentTests: XCTestCase {

    private static let armor = "-----BEGIN PGP MESSAGE-----\n\nhEwD\n-----END PGP MESSAGE-----\n"
    private static let ownText = "Content-Type: text/plain; charset=utf-8\n\nThe file is attached.\n"
    private static let ownHTML = "Content-Type: text/html; charset=utf-8\n\n<p>The file is attached.</p>\n"

    private static func mixed(_ parts: String..., headers: String = "From: a@example.com\nTo: b@example.com\n") -> Data {
        Data((headers + "Content-Type: multipart/mixed; boundary=\"MIXED\"\n\n"
            + parts.map { "--MIXED\n" + $0 }.joined(separator: "\n") + "\n--MIXED--\n").utf8)
    }

    private static func attachment(_ body: String = armor, type: String = "application/octet-stream",
                                   disposition: String = "attachment") -> String {
        "Content-Type: \(type); name=\"report.asc\"\nContent-Disposition: \(disposition); filename=\"report.asc\"\n\n" + body
    }

    /// The parts of PGP/MIME, in the multipart type `type`.
    private static func pgpMIME(_ armor: String, type: String = "multipart/encrypted") -> String {
        "Content-Type: \(type); protocol=\"application/pgp-encrypted\"; boundary=\"ENC\"\n\n"
            + "--ENC\nContent-Type: application/pgp-encrypted\n\nVersion: 1\n"
            + "--ENC\nContent-Type: application/octet-stream; name=\"encrypted.asc\"\n\n\(armor)\n--ENC--\n"
    }

    // MARK: - Left as it is

    /// Each was replaced by the decrypted attachment, and the sender's own text
    /// was gone. Not encrypted means Mail shows the message unchanged.
    func testReadableMail_withAnEncryptedPart_isNotEncrypted() {
        let forwarded = "Content-Type: message/rfc822\n\nFrom: c@example.com\nSubject: Secret\n" + Self.pgpMIME(Self.armor)
        let base64 = "Content-Type: text/plain; name=\"report.asc\"\nContent-Transfer-Encoding: base64\n\n"
            + Data(Self.armor.utf8).base64EncodedString()
        let messages = [
            "text + .asc": Self.mixed(Self.ownText, Self.attachment()),
            "text + text/plain .asc": Self.mixed(Self.ownText, Self.attachment(type: "text/plain")),
            "text + inline text/plain .asc": Self.mixed(
                Self.ownText, Self.attachment(type: "text/plain", disposition: "inline")),
            "text + base64 text/plain .asc": Self.mixed(Self.ownText, base64),
            "text + .asc labelled as PGP/MIME": Self.mixed(
                Self.ownText, Self.attachment(type: "application/pgp-encrypted")),
            ".asc before the text": Self.mixed(Self.attachment(type: "text/plain"), Self.ownText),
            "text + forwarded mail": Self.mixed(Self.ownText, forwarded),
            "forwarded mail alone": Self.mixed(forwarded),
            "HTML + .asc": Self.mixed(Self.ownHTML, Self.attachment())
        ]
        for (name, message) in messages {
            XCTAssertEqual(RawMessage.pgpContent(of: message), .init(isEncrypted: false, isSigned: false), name)
        }
    }

    // MARK: - Decrypted

    /// The message is detected as encrypted, and gpg decrypts it to "Secret body".
    private func assertDecrypts(_ message: Data, with homedir: TempGPGHomedir, _ name: String, line: UInt = #line) {
        XCTAssertTrue(RawMessage.pgpContent(of: message).isEncrypted, name, line: line)
        var result: (Data?, Data?, Error?)
        GPGServiceImpl(gnupgHome: homedir.path).decryptAndWait(data: message) { result = ($0, $1, $2) }
        XCTAssertNil(result.2, name, line: line)
        let shown = result.0.flatMap { String(data: $0, encoding: .utf8) } ?? ""
        XCTAssertTrue(shown.contains("Secret body"), "\(name): \(shown)", line: line)
    }

    func testEncryptedMail_isDecrypted() throws {
        let homedir = try TempGPGHomedir()
        func encrypt(_ text: String) throws -> String {
            let (armor, stderr, code) = try homedir.run(
                ["--armor", "--trust-model", "always", "--encrypt", "--recipient", homedir.fingerprint],
                input: Data(text.utf8))
            XCTAssertEqual(code, 0, "gpg encrypt failed: \(stderr)")
            return try XCTUnwrap(String(data: armor, encoding: .utf8))
        }
        let armor = try encrypt("Secret body")
        let other = try encrypt("Other secret")
        let from = "From: a@example.com\n"
        let html = "Content-Type: text/html; charset=utf-8\n\n<pre>\n\(armor)</pre>\n"
        let messages = [
            "inline": Data((from + "Content-Type: text/plain\n\n" + armor).utf8),
            "inline + .asc": Self.mixed("Content-Type: text/plain\n\n" + armor, Self.attachment(other)),
            "HTML only": Data((from + html).utf8),
            "HTML + text/plain .asc": Self.mixed(Self.attachment(other, type: "text/plain"), html),
            "PGP/MIME": Data((from + Self.pgpMIME(armor)).utf8),
            "PGP/MIME through Exchange": Data((from + Self.pgpMIME(armor, type: "multipart/mixed")).utf8),
            "PGP/MIME + mailing list footer": Self.mixed(Self.pgpMIME(armor), Self.ownText),
            "block in a named part": Self.mixed(Self.attachment(armor, type: "text/plain", disposition: "inline")),
            "no text + .asc": Self.mixed("Content-Type: text/plain\n", Self.attachment(armor)),
            "blank HTML + .asc": Self.mixed(
                "Content-Type: text/html\n\n<div>&nbsp;<br></div>\n", Self.attachment(armor))
        ]
        for (name, message) in messages {
            assertDecrypts(message, with: homedir, name)
        }
    }

    // MARK: - HTML-only mail

    private static func htmlPart(_ html: String, encoding: String = "7bit") -> String {
        var body = html
        if encoding == "base64" {
            body = Data(html.utf8).base64EncodedString(options: [.lineLength76Characters, .endLineWithLineFeed])
        } else if encoding == "quoted-printable" {
            // Every line wrapped at 40 characters, so breaks fall into the markers too.
            body = html.replacingOccurrences(of: "=", with: "=3D").components(separatedBy: "\n").map { line in
                var line = line[...], wrapped = ""
                while line.count > 40 {
                    var cut = line.prefix(40)
                    // Not inside "=3D".
                    while cut.suffix(2).contains("=") { cut = cut.dropLast() }
                    wrapped += cut + "=\n"
                    line = line.dropFirst(cut.count)
                }
                return wrapped + line
            }.joined(separator: "\n")
        }
        return "Content-Type: text/html; charset=utf-8\nContent-Transfer-Encoding: \(encoding)\n\n\(body)\n"
    }

    /// Only 7bit `<pre>` was decrypted (MGP-171).
    func testHTMLOnlyMail_isDecryptedInEveryEncoding() throws {
        let homedir = try TempGPGHomedir()
        let (output, stderr, code) = try homedir.run(
            ["--armor", "--comment", "Made with a tool", "--trust-model", "always", "--encrypt",
             "--recipient", homedir.fingerprint], input: Data("Secret body".utf8))
        XCTAssertEqual(code, 0, "gpg encrypt failed: \(stderr)")
        let armor = try XCTUnwrap(String(data: output, encoding: .utf8)).trimmingCharacters(in: .newlines)
        let lines = armor.components(separatedBy: "\n")
        let entities = armor.replacingOccurrences(of: "+", with: "&#43;").replacingOccurrences(of: "/", with: "&#x2F;")
            .replacingOccurrences(of: "=", with: "&#61;")
        let page = { (body: String) in "<html><head><style>p > a { color: red }</style></head><!-- a > b -->\n<body>\(body)</body></html>" }
        let forms = [
            "<pre>": page("<pre>\n\(armor)</pre>"),
            "<br>": page(lines.joined(separator: "<br>")),
            "<br> and line breaks": page(lines.joined(separator: "<br>\n")),
            "<br />, wrapped source": page(armor.replacingOccurrences(of: "with a", with: "with\na")
                .replacingOccurrences(of: "\n", with: "<br />\r\n").replacingOccurrences(of: "with<br />\r\na", with: "with\r\na")),
            "<div>": page(lines.map { "<div>\($0.isEmpty ? "&nbsp;" : $0)</div>" }.joined()),
            "entities": page(entities.replacingOccurrences(of: "\n\n", with: "\n&nbsp;\n")
                .replacingOccurrences(of: "\n", with: "<br>")),
            "no tags": armor
        ]
        for (form, html) in forms {
            for encoding in ["7bit", "quoted-printable", "base64"] {
                let part = Self.htmlPart(html, encoding: encoding)
                for (place, message) in ["alone": Data(("From: a@example.com\n" + part).utf8), "in multipart": Self.mixed(part)] {
                    let name = "\(form), \(encoding), \(place)"
                    assertDecrypts(message, with: homedir, name)
                }
            }
        }
    }

    /// Decoding finds the marker wherever it starts in the base64 text and
    /// wherever the line ends.
    func testBase64HTML_isEncryptedAtEveryOffset() {
        for length in 0..<80 {
            let html = "<p class=\"\(String(repeating: "x", count: length))\"></p><pre>\(Self.armor)</pre>"
            XCTAssertTrue(RawMessage.pgpContent(of: Self.mixed(Self.htmlPart(html, encoding: "base64"))).isEncrypted,
                          "\(length)")
        }
    }

    func testHTMLQuotingABlock_staysAsItIs() {
        let block = "<pre>\(Self.armor)</pre>"
        let plain = "Content-Type: text/plain\nContent-Transfer-Encoding: base64\n\n"
            + Data("How do I read this?\n\(Self.armor)".utf8).base64EncodedString()
        let messages = [
            "text before": Self.mixed(Self.htmlPart("<p>How do I read this?</p>" + block, encoding: "base64")),
            "text after": Self.mixed(Self.htmlPart(block + "<p>How do I read this?</p>", encoding: "base64")),
            "two blocks": Self.mixed(Self.htmlPart(block + block, encoding: "base64")),
            "plain text holds the block": Self.mixed(plain, Self.htmlPart(block, encoding: "base64"))
        ]
        for (name, message) in messages {
            XCTAssertFalse(RawMessage.pgpContent(of: message).isEncrypted, name)
        }
    }

    /// Mail waits for the detection: unclosed tags took it minutes.
    func testHTMLWithUnclosedTags_isReadInOnePass() {
        for tag in ["<", "<!--"] {
            let html = "BEGIN PGP " + String(repeating: tag, count: 300_000)
            let start = ContinuousClock.now
            XCTAssertFalse(RawMessage.pgpContent(of: Self.mixed(Self.htmlPart(html))).isEncrypted, tag)
            XCTAssertLessThan(ContinuousClock.now - start, .seconds(5), tag)
        }
    }

    func testBlockInPlainText_winsOverTheHTML() {
        let other = Self.armor.replacingOccurrences(of: "hEwD", with: "AAAA")
        let message = Self.mixed(Self.htmlPart("<pre>\(other)</pre>", encoding: "base64"),
                                 "Content-Type: text/plain\n\n" + Self.armor)
        let payload = String(data: GPGServiceImpl().extractPGPPayload(from: message), encoding: .utf8)
        XCTAssertEqual(payload, Self.armor.trimmingCharacters(in: .newlines))
    }

    // MARK: - Encrypted part in base64

    private static func base64Part(_ body: Data, type: String = "application/octet-stream",
                                   name: String = "encrypted.asc") -> String {
        "Content-Type: \(type); name=\"\(name)\"\nContent-Transfer-Encoding: base64\n\n"
            + body.base64EncodedString(options: [.lineLength76Characters, .endLineWithLineFeed])
    }

    private static let versionPart = "Content-Type: application/pgp-encrypted\n\nVersion: 1\n"

    /// Without a version part, base64 files beside a text are attachments,
    /// also when a client labels them with the version part's type.
    func testReadableMail_withBase64Attachments_isNotEncrypted() {
        let armor = Data(Self.armor.utf8), binary = Data([0x85, 0x01, 0x0C, 0x03])
        let label = "application/pgp-encrypted"
        let messages = [
            ".asc": Self.mixed(Self.ownText, Self.base64Part(armor)),
            ".pgp": Self.mixed(Self.ownText, Self.base64Part(binary, name: "report.pgp")),
            "two labelled .asc": Self.mixed(
                Self.ownText, Self.base64Part(armor, type: label), Self.base64Part(armor, type: label)),
            "two labelled .pgp": Self.mixed(
                Self.ownText, Self.base64Part(binary, type: label), Self.base64Part(binary, type: label)),
            "version part + picture": Self.mixed(
                Self.ownText, Self.versionPart, Self.base64Part(Data([0xFF, 0xD8, 0xFF, 0xE0]), name: "a.jpg"))
        ]
        for (name, message) in messages {
            XCTAssertEqual(RawMessage.pgpContent(of: message), .init(isEncrypted: false, isSigned: false), name)
        }
    }

    func testPGPMIME_inMixedWithBase64Part_isDecrypted() throws {
        let homedir = try TempGPGHomedir()
        func encrypt(_ options: [String]) throws -> Data {
            let (output, stderr, code) = try homedir.run(
                options + ["--trust-model", "always", "--encrypt", "--recipient", homedir.fingerprint],
                input: Data("Secret body".utf8))
            XCTAssertEqual(code, 0, "gpg encrypt failed: \(stderr)")
            return output
        }
        let blank = "Content-Type: text/plain\n\n"
        for (form, ciphertext) in ["armour": try encrypt(["--armor"]), "binary": try encrypt([])] {
            let part = Self.base64Part(ciphertext)
            let nested = "Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"ENC\"\n\n"
                + "--ENC\n\(Self.versionPart)\n--ENC\n\(part)\n--ENC--\n"
            let exchange = Self.mixed(blank, Self.versionPart, part)
            let exchangeText = try XCTUnwrap(String(data: exchange, encoding: .utf8))
            let messages = [
                "through Exchange": exchange,
                "through Exchange, with CRLF": Data(exchangeText.replacingOccurrences(of: "\n", with: "\r\n").utf8),
                "mailing list footer": Self.mixed(nested, Self.ownText)
            ]
            for (name, message) in messages {
                assertDecrypts(message, with: homedir, "\(form), \(name)")
            }
        }
    }
}

// KeyImportTests.swift
// MailGPGTests – importing a key someone sent, as Manage Keys does.

import XCTest
@testable import MailGPG

final class KeyImportTests: XCTestCase {

    /// The user's keyring, and the sender's, where the keys to import are made.
    private var homedir: TempGPGHomedir!
    private var sender: TempGPGHomedir!
    private var svc: GPGServiceImpl!
    private var defaults: UserDefaults!
    private let suite = "KeyImportTests-\(UUID().uuidString)"

    override func setUpWithError() throws {
        try super.setUpWithError()
        homedir = try TempGPGHomedir()
        sender = try TempGPGHomedir()
        defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        svc = GPGServiceImpl(gnupgHome: homedir.path, correspondents: CorrespondentStore(defaults: defaults))
    }

    override func tearDownWithError() throws {
        defaults.removePersistentDomain(forName: suite)
        homedir = nil
        sender = nil
        svc = nil
        try super.tearDownWithError()
    }

    // MARK: - Helpers

    private func preview(_ data: Data) throws -> KeyImportPreview {
        var result: (Data?, Error?)
        svc.previewKey(keyData: data) { result = ($0, $1) }
        if let error = result.1 { throw error }
        return try xpcDecode(KeyImportPreview.self, from: XCTUnwrap(result.0))
    }

    @discardableResult
    private func importKey(_ data: Data, _ fingerprint: String) throws -> KeyInfo {
        var result: (Data?, Error?)
        svc.importKey(keyData: data, fingerprint: fingerprint) { result = ($0, $1) }
        if let error = result.1 { throw error }
        return try xpcDecode(KeyInfo.self, from: XCTUnwrap(result.0))
    }

    private func publicKeys() throws -> [KeyInfo] {
        var result: (Data?, Error?)
        svc.listPublicKeys { result = ($0, $1) }
        return try xpcDecode([KeyInfo].self, from: XCTUnwrap(result.0))
    }

    /// Makes a key in the sender's keyring and returns its fingerprint.
    private func makeKey(_ uid: String, expires: String = "never", in home: TempGPGHomedir? = nil) throws -> String {
        let home: TempGPGHomedir = home ?? sender
        let (status, stderr, code) = try home.run(
            ["--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--status-fd", "1",
             "--quick-gen-key", uid, "ed25519", "sign", expires])
        XCTAssertEqual(code, 0, stderr)
        let created = try XCTUnwrap(String(data: status, encoding: .utf8)?
            .split(separator: "\n").first { $0.contains("KEY_CREATED") })
        return String(try XCTUnwrap(created.split(separator: " ").last))
    }

    private func export(_ fingerprints: String..., armor: Bool = false) throws -> Data {
        let (data, stderr, code) = try sender.run((armor ? ["--armor"] : []) + ["--export"] + fingerprints)
        XCTAssertEqual(code, 0, stderr)
        return data
    }

    /// What an import could change: the keyring with its signatures, secret keys, owner trust and the pins.
    private func state() throws -> [String] {
        let listing = try [["--list-keys", "--with-colons", "--with-sig-check"], ["--export-ownertrust"]].map {
            String(gpgOutput: try homedir.run($0).0).split(separator: "\n")
                .filter { !$0.hasPrefix("tru:") && !$0.hasPrefix("#") }.joined(separator: "\n")
        }
        let secrets = try FileManager.default.contentsOfDirectory(atPath: homedir.path + "/private-keys-v1.d")
        return listing + secrets.sorted() + ["\(defaults.dictionary(forKey: "pinnedKeys") ?? [:])"]
    }

    /// Both calls refuse the data and leave everything as it was.
    private func assertRefused(_ data: Data, _ expected: GPGXPCError, fingerprint: String = "",
                               _ message: String = "", line: UInt = #line) throws {
        let before = try state()
        XCTAssertThrowsError(try preview(data), message, line: line) {
            XCTAssertEqual(GPGXPCError(nsError: $0), expected, message, line: line)
        }
        XCTAssertThrowsError(try importKey(data, fingerprint), message, line: line) {
            XCTAssertEqual(GPGXPCError(nsError: $0), expected, message, line: line)
        }
        XCTAssertEqual(try state(), before, "Nothing may change. \(message)", line: line)
    }

    // MARK: - Refused

    /// `gpg --import` would take a secret key without a prompt.
    func testSecretKeyIsRefused() throws {
        let carol = try makeKey("Carol <carol@example.net>")
        for armor in [["--armor"], []] {
            let (secret, _, code) = try sender.run(armor + ["--export-secret-keys", carol])
            XCTAssertEqual(code, 0)
            try assertRefused(secret, .secretKey, fingerprint: carol)
            try assertRefused(try export(sender.fingerprint, armor: !armor.isEmpty) + secret, .secretKey,
                              fingerprint: carol, "after a public key")
        }
    }

    func testDataWithoutKeyIsRefused() throws {
        try assertRefused(Data(), .noKey, "empty")
        try assertRefused(Data("Hello,\nhere is my key.\n".utf8), .noKey, "plain text")
        try assertRefused(Data((0..<2000).map { UInt8(truncatingIfNeeded: $0 &* 7) }), .noKey, "binary")
        let armored = try export(sender.fingerprint, armor: true)
        try assertRefused(armored.prefix(60), .noKey, "cut off")
    }

    func testMoreThanOneKeyIsRefused() throws {
        let carol = try makeKey("Carol <carol@example.net>")
        try assertRefused(try export(carol, sender.fingerprint), .severalKeys, fingerprint: carol, "binary")
        try assertRefused(try export(carol, armor: true) + export(sender.fingerprint, armor: true),
                          .severalKeys, fingerprint: carol, "two blocks")
    }

    /// The page can't show a revocation of another key, so it must not come along.
    func testRevocationNextToKeyIsRefused() throws {
        let carol = try makeKey("Carol <carol@example.net>")
        let certificate = try String(contentsOfFile: "\(sender.path)/openpgp-revocs.d/\(sender.fingerprint).rev",
                                     encoding: .utf8).replacingOccurrences(of: ":-----BEGIN", with: "-----BEGIN")
        try importKey(try export(sender.fingerprint), sender.fingerprint)
        try assertRefused(try export(carol, armor: true) + Data(certificate.utf8), .severalKeys, fingerprint: carol)
        try assertRefused(Data(certificate.utf8), .noKey, fingerprint: sender.fingerprint)
    }

    /// Only the key that was shown is imported.
    func testOtherFingerprintIsRefused() throws {
        let before = try state()
        XCTAssertThrowsError(try importKey(try export(sender.fingerprint), homedir.fingerprint))
        XCTAssertEqual(try state(), before)
    }

    // MARK: - Shown and imported

    func testKeyIsShownThenImported() throws {
        let carol = try makeKey("Carol Example <Carol@example.net>", expires: "2y")
        let (_, stderr, code) = try sender.run(["--batch", "--pinentry-mode", "loopback", "--passphrase", "",
                                                "--quick-add-uid", carol, "Carol Example <carol@work.example>"])
        XCTAssertEqual(code, 0, stderr)
        let before = try state()

        for data in [try export(carol), Data("Hi,\n\n".utf8) + (try export(carol, armor: true)) + Data("Bye\n".utf8)] {
            let shown = try preview(data)
            XCTAssertEqual(shown.key.fingerprint, carol)
            XCTAssertEqual(shown.key.name, "Carol Example")
            XCTAssertEqual(Set(shown.key.addresses), ["Carol@example.net", "carol@work.example"])
            XCTAssertNotNil(shown.key.expiresAt)
            XCTAssertFalse(shown.isUpdate)
            XCTAssertEqual(shown.otherKeys, [])
            XCTAssertEqual(try state(), before, "Showing a key must not import it")

            XCTAssertEqual(try importKey(data, carol).fingerprint, carol)
            let key = try XCTUnwrap(publicKeys().first { $0.fingerprint == carol })
            XCTAssertEqual(Set(key.emails), ["carol@example.net", "carol@work.example"])
            XCTAssertFalse(key.isVerified)
            XCTAssertEqual(key.locallyVerified, [])
            _ = try homedir.run(["--batch", "--yes", "--delete-keys", carol])
        }
    }

    /// A user ID the key didn't sign is neither shown nor imported.
    func testForgedAddressIsLeftOut() throws {
        let carol = try makeKey("Carol <carol@example.net>")
        let uid = Data("Eve <eve@example.org>".utf8)
        let forged = try export(carol) + Data([0xB4, UInt8(uid.count)]) + uid
        XCTAssertEqual(try preview(forged).key.addresses, ["carol@example.net"])
        try importKey(forged, carol)
        XCTAssertEqual(try publicKeys().first { $0.fingerprint == carol }?.emails, ["carol@example.net"])
    }

    func testExpiredKeyShowsItsAddress() throws {
        let carol = try makeKey("Carol <carol@example.net>", expires: "seconds=1")
        let data = try export(carol)
        Thread.sleep(forTimeInterval: 2.1)
        let shown = try preview(data)
        XCTAssertEqual(shown.key.addresses, ["carol@example.net"])
        XCTAssertFalse(shown.key.isUsable())
    }

    func testKeyYouHaveIsUpdated() throws {
        let carol = try makeKey("Carol <carol@example.net>", expires: "1y")
        try importKey(try export(carol), carol)
        _ = try homedir.run(["--batch", "--quick-lsign-key", carol])
        let old = try XCTUnwrap(publicKeys().first { $0.fingerprint == carol })
        XCTAssertTrue(old.isVerified)

        XCTAssertEqual(try sender.run(["--batch", "--quick-set-expire", carol, "3y"]).2, 0)
        let data = try export(carol)
        XCTAssertTrue(try preview(data).isUpdate)
        XCTAssertEqual(try preview(data).otherKeys, [])
        try importKey(data, carol)
        let new = try XCTUnwrap(publicKeys().first { $0.fingerprint == carol })
        XCTAssertGreaterThan(try XCTUnwrap(new.expiresAt), try XCTUnwrap(old.expiresAt))
        XCTAssertTrue(new.isVerified, "What you verified stays")
    }

    /// The key you had stays pinned and in use; the new one is only added.
    func testOtherKeyForAddressIsNamedAndStaysPinned() throws {
        let known = try makeKey("Ben <ben@example.com>", in: homedir)
        CorrespondentStore(defaults: defaults).pin(fingerprint: known, for: "ben@example.com")
        let new = try makeKey("Ben <Ben@example.com>")
        let data = try export(new)

        XCTAssertEqual(try preview(data).otherKeys,
                       [.init(keyID: String(known.suffix(8)), address: "Ben@example.com")])
        try importKey(data, new)
        XCTAssertEqual(svc.pinnedFingerprint(for: "ben@example.com"), known)
        XCTAssertEqual(try svc.resolveKey(email: "ben@example.com")?.fingerprint, known)
    }

    func testExpiredKeyForAddressIsNamed() throws {
        let known = try makeKey("Ben <ben@example.com>", expires: "seconds=1", in: homedir)
        let new = try makeKey("Ben <ben@example.com>")
        Thread.sleep(forTimeInterval: 2.1)
        XCTAssertEqual(try preview(try export(new)).otherKeys.map(\.keyID), [String(known.suffix(8))])
    }
}

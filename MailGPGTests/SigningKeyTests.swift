// SigningKeyTests.swift
// MailGPGTests – which own keys can sign and decrypt, as gpg lists them (MGP-139, MGP-212).

import XCTest
@testable import MailGPG

final class SigningKeyTests: XCTestCase {

    // MARK: - Real gpg

    private let sender = "me@example.com"

    /// Adds a key for `sender` made at `created` and returns its fingerprint.
    private func addKey(in homedir: TempGPGHomedir, created: Int, usage: String) throws -> String {
        // `--yes`: gpg asks before a second key for one address.
        try gpg(["--yes", "--faked-system-time", "\(created)", "--quick-gen-key", "Me <\(sender)>", "ed25519", usage, "never"],
                in: homedir)
    }

    /// Runs gpg without a passphrase and returns the fingerprint it reports as created.
    @discardableResult
    private func gpg(_ args: [String], in homedir: TempGPGHomedir) throws -> String {
        let (_, stderr, code) = try homedir.run(
            ["--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--status-fd", "2"] + args)
        XCTAssertEqual(code, 0, stderr)
        let created = stderr.components(separatedBy: "\n").last { $0.contains("KEY_CREATED") }
        return try XCTUnwrap(created?.components(separatedBy: " ").last)
    }

    private func listed(by svc: GPGServiceImpl) throws -> [KeyInfo] {
        var keys: Data?
        svc.listSecretKeys { data, error in
            XCTAssertNil(error)
            keys = data
        }
        return try xpcDecode([KeyInfo].self, from: XCTUnwrap(keys))
    }

    func testNewerKeyWithAnExpiredSigningSubkey_isNotChosen() throws {
        let homedir = try TempGPGHomedir()
        let svc = GPGServiceImpl(gnupgHome: homedir.path)
        let newer = try addKey(in: homedir, created: 1_700_000_000, usage: "cert")
        for (algorithm, usage, expiry) in [("ed25519", "sign", "1d"), ("cv25519", "encr", "never")] {
            try gpg(["--faked-system-time", "1700000000", "--quick-add-key", newer, algorithm, usage, expiry],
                    in: homedir)
        }
        func sign(_ fingerprint: String) -> Data? {
            var signed: Data?
            svc.signAndWait(data: GPGCryptoTests.testMessage, signerKeyID: fingerprint) { data, _ in signed = data }
            return signed
        }

        let alone = try listed(by: svc)
        XCTAssertNil(sign(newer), "gpg itself must refuse this key, or the test shows nothing")
        XCTAssertNil(OutgoingMessage.signingKey(for: sender, in: alone, preferred: newer))
        XCTAssertEqual(OutgoingMessage.noSigningKeyReason(for: sender, in: alone),
                       "The signing subkey of your key for \(sender) has expired.")
        XCTAssertEqual(OutgoingMessage.sentCopyKey(for: sender, in: alone, preferred: nil)?.fingerprint, newer)

        let older = try addKey(in: homedir, created: 1_600_000_000, usage: "sign")
        for preferred in [nil, newer] {
            let signer = OutgoingMessage.signingKey(for: sender, in: try listed(by: svc), preferred: preferred)
            XCTAssertEqual(signer?.fingerprint, older)
        }
        XCTAssertNotNil(sign(older))
    }

    /// MGP-212: gpg encrypts to the newest encryption subkey, also when only
    /// an older one has its secret half on this Mac.
    func testKeyWithoutTheSecretHalfOfItsEncryptionSubkey_isNotTheSentCopysKey() throws {
        let homedir = try TempGPGHomedir()
        let svc = GPGServiceImpl(gnupgHome: homedir.path)
        let mine = try addKey(in: homedir, created: 1_700_000_000, usage: "cert,sign")
        for created in [1_700_000_001, 1_700_000_002] {
            try gpg(["--faked-system-time", "\(created)", "--quick-add-key", mine, "cv25519", "encr", "never"],
                    in: homedir)
        }
        func sentCopyKey() throws -> String? {
            OutgoingMessage.sentCopyKey(for: sender, in: try listed(by: svc), preferred: mine)?.fingerprint
        }
        XCTAssertEqual(try sentCopyKey(), mine)

        let (listing, _, _) = try homedir.run(["--with-colons", "--with-keygrip", "--list-secret-keys", mine])
        let keygrips = String(gpgOutput: listing).components(separatedBy: "\n").filter { $0.hasPrefix("grp:") }
        let newest = try XCTUnwrap(keygrips.last).components(separatedBy: ":")[9]
        try FileManager.default.removeItem(atPath: "\(homedir.path)/private-keys-v1.d/\(newest).key")

        var encrypted: Data?
        svc.encrypt(data: GPGCryptoTests.testMessage, recipientFingerprints: [mine],
                    hiddenRecipientFingerprints: []) { data, _ in encrypted = data }
        var plain: Data?
        svc.decryptAndWait(data: try XCTUnwrap(encrypted, "still allowed as a recipient")) { data, _, _ in plain = data }
        XCTAssertNil(plain, "gpg itself must fail to decrypt, or the test shows nothing")

        XCTAssertEqual(try sentCopyKey(), homedir.fingerprint)
    }

    // MARK: - From the listing alone

    private typealias Record = (validity: String, capabilities: String, secret: String)

    /// The key gpg lists as these `sec` and `ssb` records, made a second apart
    /// unless `created` says when. Each is given as validity, capabilities and
    /// field 15: `+`, `#` or a card's serial number.
    private func key(_ records: [Record], created: [Int]? = nil) -> KeyInfo? {
        let lines = records.enumerated().map { index, record in
            "\(index == 0 ? "sec" : "ssb"):\(record.validity):255:22:AABBCCDD11223344:"
                + "\(created?[index] ?? 1_600_000_000 + index)::::::\(record.capabilities):::\(record.secret)::ed25519::"
                + (index == 0 ? "\nfpr:::::::::AABBCCDD112233441122334411223344AABBCCDD:"
                    + "\nuid:u::::1::H::Me <me@example.com>:" : "")
        }
        return GPGServiceImpl().parseColonOutput(lines.joined(separator: "\n"), wantSecretKeys: true).first
    }

    private func signing(_ records: Record...) -> KeyInfo.Signing? { key(records)?.signing }

    private func canDecrypt(_ records: Record..., created: [Int]? = nil) -> Bool? {
        key(records, created: created)?.canDecrypt
    }

    func testCanDecryptWithTheSubkeyGpgEncryptsTo() {
        XCTAssertEqual(canDecrypt(("u", "cSEC", "#"), ("u", "e", "+")), true)
        XCTAssertEqual(canDecrypt(("u", "cSEC", "+"), ("u", "e", "#")), false)
        // The newest usable one, in whatever order they are listed.
        XCTAssertEqual(canDecrypt(("u", "cSEC", "+"), ("u", "e", "+"), ("u", "e", "#")), false)
        XCTAssertEqual(canDecrypt(("u", "cSEC", "+"), ("u", "e", "#"), ("u", "e", "+")), true)
        XCTAssertEqual(canDecrypt(("u", "cSEC", "+"), ("u", "e", "+"), ("u", "e", "#"), created: [1, 3, 2]), true)
        for unusable in ["r", "e", "i"] {
            XCTAssertEqual(canDecrypt(("u", "cSEC", "+"), ("u", "e", "+"), (unusable, "e", "#")), true)
        }
        // Of two made in the same second the first; one dated ahead not yet.
        XCTAssertEqual(canDecrypt(("u", "cSEC", "+"), ("u", "e", "#"), ("u", "e", "+"), created: [1, 2, 2]), false)
        XCTAssertEqual(canDecrypt(("u", "cSEC", "+"), ("u", "e", "+"), ("u", "e", "#"),
                                  created: [1, 2, 9_999_999_999]), true)
        // The primary only when no subkey can.
        XCTAssertEqual(canDecrypt(("u", "escSEC", "+"), ("u", "e", "#")), false)
        XCTAssertEqual(canDecrypt(("u", "escSEC", "#"), ("u", "e", "+")), true)
        XCTAssertEqual(canDecrypt(("u", "escSEC", "+"), ("e", "e", "#")), true)
    }

    func testSmartcardKeyIsTheSentCopysKey() throws {
        let card = try XCTUnwrap(key([("u", "cSEC", "#"), ("u", "e", "D2760001240100000006")]))
        XCTAssertEqual(OutgoingMessage.sentCopyKey(for: sender, in: [card], preferred: nil), card)
    }

    func testPrimaryOrSubkeyCanSign() {
        XCTAssertEqual(signing(("u", "scSC", "+")), .available)
        XCTAssertEqual(signing(("u", "cSC", "#"), ("u", "s", "+")), .available)
        XCTAssertEqual(signing(("u", "cSC", "#"), ("u", "s", "D2760001240100000006")), .available)
        XCTAssertEqual(signing(("u", "cSC", "+"), ("e", "s", "+"), ("u", "s", "+")), .available)
        // gpg signs with a disabled key, and with the primary when only the subkey's secret is gone.
        XCTAssertEqual(signing(("u", "scSCD", "+")), .available)
        XCTAssertEqual(signing(("u", "scSC", "+"), ("u", "s", "#")), .available)
    }

    func testNoPartCanSign() {
        XCTAssertEqual(signing(("u", "cEC", "+"), ("u", "e", "+")), .missing)
        XCTAssertEqual(signing(("u", "cC", "+"), ("r", "s", "+")), .missing)
        XCTAssertEqual(signing(("u", "cEC", "+"), ("e", "s", "+"), ("u", "e", "+")), .expired)
        // The secret half is elsewhere: renewing the expired subkey isn't what helps.
        XCTAssertEqual(signing(("u", "scESC", "#"), ("e", "s", "+"), ("u", "e", "+")), .missing)
    }
}

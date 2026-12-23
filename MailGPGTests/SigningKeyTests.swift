// SigningKeyTests.swift
// MailGPGTests – which own keys can sign, as gpg lists them (MGP-139).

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

    func testNewerKeyWithAnExpiredSigningSubkey_isNotChosen() throws {
        let homedir = try TempGPGHomedir()
        let svc = GPGServiceImpl(gnupgHome: homedir.path)
        let newer = try addKey(in: homedir, created: 1_700_000_000, usage: "cert")
        for (algorithm, usage, expiry) in [("ed25519", "sign", "1d"), ("cv25519", "encr", "never")] {
            try gpg(["--faked-system-time", "1700000000", "--quick-add-key", newer, algorithm, usage, expiry],
                    in: homedir)
        }
        func listed() throws -> [KeyInfo] {
            var keys: Data?
            svc.listSecretKeys { data, error in
                XCTAssertNil(error)
                keys = data
            }
            return try xpcDecode([KeyInfo].self, from: XCTUnwrap(keys))
        }
        func sign(_ fingerprint: String) -> Data? {
            var signed: Data?
            svc.sign(data: GPGCryptoTests.testMessage, signerKeyID: fingerprint) { data, _ in signed = data }
            return signed
        }

        let alone = try listed()
        XCTAssertNil(sign(newer), "gpg itself must refuse this key, or the test shows nothing")
        XCTAssertNil(OutgoingMessage.signingKey(for: sender, in: alone, preferred: newer))
        XCTAssertEqual(OutgoingMessage.noSigningKeyReason(for: sender, in: alone),
                       "The signing subkey of your key for \(sender) has expired.")
        XCTAssertEqual(OutgoingMessage.sentCopyKey(for: sender, in: alone, preferred: nil)?.fingerprint, newer)

        let older = try addKey(in: homedir, created: 1_600_000_000, usage: "sign")
        for preferred in [nil, newer] {
            let signer = OutgoingMessage.signingKey(for: sender, in: try listed(), preferred: preferred)
            XCTAssertEqual(signer?.fingerprint, older)
        }
        XCTAssertNotNil(sign(older))
    }

    // MARK: - From the listing alone

    /// What a key listed as these `sec` and `ssb` records can do. Each is given
    /// as validity, capabilities and field 15: `+`, `#` or a card's serial number.
    private func signing(_ records: (validity: String, capabilities: String, secret: String)...) -> KeyInfo.Signing? {
        let lines = records.enumerated().map { index, record in
            "\(index == 0 ? "sec" : "ssb"):\(record.validity):255:22:AABBCCDD11223344:1600000000::::::"
                + "\(record.capabilities):::\(record.secret)::ed25519::"
                + (index == 0 ? "\nfpr:::::::::AABBCCDD112233441122334411223344AABBCCDD:"
                    + "\nuid:u::::1::H::Me <me@example.com>:" : "")
        }
        return GPGServiceImpl().parseColonOutput(lines.joined(separator: "\n"), wantSecretKeys: true).first?.signing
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

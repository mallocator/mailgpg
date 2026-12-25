// VerifyFailureTests.swift
// MailGPGTests – `verify` when gpg itself fails, through real GPG (MGP-127).

import XCTest
@testable import MailGPG

final class VerifyFailureTests: XCTestCase {

    private var homedir: TempGPGHomedir!
    private let text = Data("Hello".utf8)

    override func setUpWithError() throws {
        try super.setUpWithError()
        homedir = try TempGPGHomedir()
    }

    override func tearDownWithError() throws {
        homedir = nil
        try super.tearDownWithError()
    }

    private func signature() throws -> Data {
        let (signature, stderr, code) = try homedir.run(["--detach-sign", "--armor", "--batch"], input: text)
        XCTAssertEqual(code, 0, stderr)
        return signature
    }

    private func verify(_ signature: Data, with service: GPGServiceImpl? = nil) -> (status: SecurityStatus?, error: NSError?) {
        var result: (SecurityStatus?, NSError?)
        (service ?? GPGServiceImpl(gnupgHome: homedir.path)).verify(data: text, signature: signature) {
            result = ($0.flatMap { try? xpcDecode(SecurityStatus.self, from: $0) }, $1 as NSError?)
        }
        return result
    }

    private func configure(_ line: String) throws {
        try (line + "\n").write(toFile: homedir.path + "/gpg.conf", atomically: true, encoding: .utf8)
    }

    func testBrokenConfigurationIsAnErrorAndNotAVerdict() throws {
        let signature = try signature()
        for line in ["no-such-option", "digest-algo NOPE"] {
            try configure(line)
            let (status, error) = verify(signature)
            XCTAssertNil(status, line)
            XCTAssertEqual(error?.code, GPGXPCError.gpgFailed.rawValue, line)
            XCTAssertEqual(error?.localizedDescription, "GnuPG rejects its configuration. Check ~/.gnupg/gpg.conf.", line)
        }
        try configure("")
        guard case .signed = verify(signature).status else { return XCTFail("The signature is good") }
    }

    /// gpg reads the signature, then stops at a trust database it can't use.
    func testGPGStoppingMidwayIsAnErrorAndNotAVerdict() throws {
        let signature = try signature()
        try Data("x".utf8).write(to: URL(fileURLWithPath: homedir.path + "/trustdb.gpg"))
        let (status, error) = verify(signature)
        XCTAssertNil(status)
        XCTAssertEqual(error?.code, GPGXPCError.gpgFailed.rawValue)
    }

    func testMissingGPGIsAnErrorAndNotAVerdict() throws {
        let service = GPGServiceImpl(gnupgHome: homedir.path, locateGPG: { throw GPGLocatorError.notFound })
        let (status, error) = verify(try signature(), with: service)
        XCTAssertNil(status)
        XCTAssertEqual(error?.code, GPGXPCError.gpgNotFound.rawValue)
        XCTAssertEqual(error?.localizedDescription, "GnuPG was not found. Install it with \"brew install gnupg\".")
    }

    /// The compose panel and Mail's buttons go by the ping (MGP-185).
    func testPingSaysGPGIsMissing() {
        let service = GPGServiceImpl(gnupgHome: homedir.path, locateGPG: { throw GPGLocatorError.notFound })
        service.ping { version, error in
            XCTAssertNil(version)
            XCTAssertEqual((error as NSError?)?.code, GPGXPCError.gpgNotFound.rawValue)
            XCTAssertEqual(error?.localizedDescription, "GnuPG was not found. Install it with \"brew install gnupg\".")
        }
    }

    func testMalformedSignaturesAreStillInvalid() throws {
        let armored = try signature()
        let (key, _, _) = try homedir.run(["--armor", "--export"])
        let (attached, _, _) = try homedir.run(["--armor", "--sign", "--batch"], input: text)
        let cases = [("empty", Data()), ("not armour", Data("garbage".utf8)), ("cut off", armored.prefix(120)),
                     ("a key", key), ("not detached", attached)]
        for (name, signature) in cases {
            let (status, error) = verify(signature)
            XCTAssertNil(error, name)
            XCTAssertEqual(status, .signatureInvalid(reason: "No valid signature found"), name)
        }
    }

    /// gpg rejects MD5 signatures without judging them (MGP-135).
    func testMD5SignatureIsNotCheckedAndSaysWhy() throws {
        let (signature, stderr, code) = try homedir.run(
            ["--detach-sign", "--armor", "--batch", "--allow-weak-digest-algos", "--digest-algo", "MD5"], input: text)
        XCTAssertEqual(code, 0, stderr)
        let (status, error) = verify(signature)
        XCTAssertNil(error)
        XCTAssertEqual(status, .signatureUnsupported(
            reason: "Signed with key \(try homedir.subkeyID()) using MD5, which GnuPG does not accept.",
            encrypted: false))
    }

    func testVerdictsAreNotFailures() {
        let service = GPGServiceImpl(gnupgHome: homedir.path)
        for keyword in ["GOODSIG", "BADSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "ERRSIG", "NO_PUBKEY"] {
            XCTAssertNil(service.verificationFailure(status: "[GNUPG:] NEWSIG\n[GNUPG:] \(keyword) AABBCCDD11223344 x\n"),
                         keyword)
        }
        XCTAssertNotNil(service.verificationFailure(status: ""))
    }
}

// TempGPGHomedir.swift
// MailGPGTests – test infrastructure

import Foundation
import XCTest
@testable import MailGPG

/// An isolated GPG homedir in a temp directory, pre-populated with a single
/// no-passphrase RSA test key pair. Used by integration tests so they never
/// touch the user's real ~/.gnupg.
///
/// Usage:
///   override func setUpWithError() throws {
///       homedir = try TempGPGHomedir()
///       svc = GPGServiceImpl(gnupgHome: homedir.path)
///   }
///   override func tearDownWithError() throws { homedir = nil }
///
/// deinit kills the gpg-agent for this homedir and removes the directory.
final class TempGPGHomedir {

    /// Absolute path to the isolated homedir.
    let path: String
    /// Full 40-character fingerprint of the generated test key.
    private(set) var fingerprint: String = ""
    /// Email address used for the test key.
    let email = "mailgpg-test@example.com"

    /// The primary key can encrypt too, unless `signOnlyPrimary`: then only
    /// the subkey can, as in the keys gpg makes by default.
    init(signOnlyPrimary: Bool = false) throws {
        // Use /tmp (not NSTemporaryDirectory) to keep the path short.
        // macOS Unix domain socket paths are limited to ~104 chars.
        // NSTemporaryDirectory() resolves to /var/folders/…/T/ (~60 chars),
        // which leaves no room for the UUID + "/S.gpg-agent" suffix.
        let url = URL(fileURLWithPath: "/tmp")
            .appendingPathComponent("gpg-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        // GPG requires 0700 on the homedir or it refuses to use it.
        try FileManager.default.setAttributes([.posixPermissions: 0o700],
                                               ofItemAtPath: url.path)
        self.path = url.path

        // allow-loopback-pinentry: prevents GPG from ever opening a GUI passphrase
        // dialog. Combined with %no-protection keys, no pinentry is ever invoked.
        try "allow-loopback-pinentry\n".write(
            toFile: url.appendingPathComponent("gpg-agent.conf").path,
            atomically: true, encoding: .utf8)

        fingerprint = try generateTestKey(signOnlyPrimary: signOnlyPrimary)
    }

    deinit {
        killAgent()
        try? FileManager.default.removeItem(atPath: path)
    }

    // MARK: - Setup helpers

    private func generateTestKey(signOnlyPrimary: Bool) throws -> String {
        let batch = """
            %echo Generating MailGPG integration-test key
            Key-Type: RSA
            Key-Length: 2048\(signOnlyPrimary ? "\nKey-Usage: sign" : "")
            Subkey-Type: RSA
            Subkey-Length: 2048\(signOnlyPrimary ? "\nSubkey-Usage: encrypt" : "")
            Name-Real: MailGPG Test
            Name-Email: \(email)
            Expire-Date: 0
            %no-protection
            %commit
            """
        let batchURL = URL(fileURLWithPath: path).appendingPathComponent("keygen.batch")
        try batch.write(to: batchURL, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: batchURL) }

        let (_, stderr, code) = try run(["--batch", "--gen-key", batchURL.path])
        guard code == 0 else {
            throw NSError(domain: "TempGPGHomedir", code: Int(code), userInfo: [
                NSLocalizedDescriptionKey: "Key generation failed (exit \(code)): \(stderr)"
            ])
        }
        return try extractFingerprint(for: email)
    }

    private func extractFingerprint(for email: String) throws -> String {
        let (out, _, _) = try run(["--list-keys", "--with-colons", "--fixed-list-mode", email])
        let text = String(data: out, encoding: .utf8) ?? ""
        for line in text.split(separator: "\n") {
            let fields = line.split(separator: ":", omittingEmptySubsequences: false)
            if fields.first == "fpr", fields.count >= 10 {
                let fp = String(fields[9])
                if !fp.isEmpty { return fp }
            }
        }
        throw NSError(domain: "TempGPGHomedir", code: -1, userInfo: [
            NSLocalizedDescriptionKey: "Could not extract fingerprint for \(email)"
        ])
    }

    /// Key ID of the subkey of `key`, by default the test key, which gpg signs with.
    func subkeyID(of key: String? = nil) throws -> String {
        let (out, _, _) = try run(["--list-keys", "--with-colons", key ?? fingerprint])
        let subkey = String(data: out, encoding: .utf8)?.split(separator: "\n").first { $0.hasPrefix("sub:") }
        return String(try XCTUnwrap(subkey).split(separator: ":", omittingEmptySubsequences: false)[4])
    }

    private var promptLog: String { path + "/prompts" }

    /// How many prompts came up since the first `usePinentry`.
    var prompts: Int {
        (try? String(contentsOfFile: promptLog, encoding: .utf8))?.split(separator: "\n").count ?? 0
    }

    /// Answers the prompts that `usePinentry(answering:held:)` keeps open, and later ones at once.
    func releasePrompts() throws {
        try Data().write(to: URL(fileURLWithPath: path + "/release"))
    }

    /// Makes gpg-agent ask a pinentry that answers GETPIN with `answer`, or
    /// one that doesn't exist. The restart also forgets cached passphrases.
    /// Each prompt adds a line to `promptLog`, and with `held` stays open until
    /// `releasePrompts`.
    func usePinentry(answering answer: String?, held: Bool = false) throws {
        let pinentry = path + "/pinentry"
        if let answer {
            try """
                #!/bin/sh
                echo OK
                while read -r command rest; do
                    case "$command" in
                        GETPIN)
                            echo asked >> '\(promptLog)'
                            \(held ? "while [ -d '\(path)' ] && [ ! -e '\(path)/release' ]; do sleep 0.1; done" : "")
                            printf '\(answer)\\n' ;;
                        BYE) echo OK; exit 0 ;;
                        *) echo OK ;;
                    esac
                done

                """.write(toFile: pinentry, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: pinentry)
        }
        try "pinentry-program \(pinentry)\n".write(
            toFile: path + "/gpg-agent.conf", atomically: true, encoding: .utf8)
        killAgent()
    }

    private func killAgent() {
        guard let gpgPath = try? GPGLocator.locate() else { return }
        let gpgconfPath = URL(fileURLWithPath: gpgPath)
            .deletingLastPathComponent()
            .appendingPathComponent("gpgconf").path
        guard FileManager.default.isExecutableFile(atPath: gpgconfPath) else { return }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: gpgconfPath)
        p.arguments = ["--homedir", path, "--kill", "gpg-agent"]
        p.environment = makeEnv()
        p.standardOutput = FileHandle.nullDevice
        p.standardError  = FileHandle.nullDevice
        try? p.run()
        p.waitUntilExit()
    }

    // MARK: - Passphrase prompt

    /// Pinentry answers for `usePinentry(answering:)`.
    static let promptClosed = "ERR 83886179 Operation cancelled <Pinentry>"
    static let wrongPassphrase = "D wrong\\nOK"

    /// Adds a key with a passphrase and returns its fingerprint.
    func addProtectedKey() throws -> String {
        let (_, stderr, code) = try run(
            ["--batch", "--pinentry-mode", "loopback", "--passphrase", "secret", "--status-fd", "2",
             "--quick-gen-key", "protected@example.com"])
        XCTAssertEqual(code, 0, stderr)
        let created = try XCTUnwrap(stderr.components(separatedBy: "\n").first { $0.contains("KEY_CREATED") })
        return try XCTUnwrap(created.components(separatedBy: " ").last)
    }

    // MARK: - GPG subprocess runner

    /// Run a GPG command inside this homedir. Returns (stdout, stderr, exitCode).
    /// Used by test fixtures for setup/teardown operations outside of GPGServiceImpl.
    func run(_ args: [String], input: Data? = nil) throws -> (Data, String, Int32) {
        let gpgPath = try GPGLocator.locate()
        let process = Process()
        process.executableURL = URL(fileURLWithPath: gpgPath)
        process.arguments = ["--no-tty"] + args
        process.environment = makeEnv()

        let outPipe = Pipe()
        let errPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError  = errPipe

        if let input {
            let inPipe = Pipe()
            process.standardInput = inPipe
            try process.run()
            DispatchQueue.global().async {
                inPipe.fileHandleForWriting.write(input)
                inPipe.fileHandleForWriting.closeFile()
            }
        } else {
            try process.run()
        }

        // Read stdout and stderr concurrently to prevent pipe-buffer deadlock.
        // Each is written by one reader; group.wait() orders the reads after both.
        nonisolated(unsafe) var stdout  = Data()
        nonisolated(unsafe) var errData = Data()
        let group   = DispatchGroup()
        group.enter()
        DispatchQueue.global().async {
            stdout = outPipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        group.enter()
        DispatchQueue.global().async {
            errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        group.wait()
        process.waitUntilExit()

        return (stdout, String(data: errData, encoding: .utf8) ?? "", process.terminationStatus)
    }

    private func makeEnv() -> [String: String] {
        var env = ProcessInfo.processInfo.environment
        env["GNUPGHOME"] = path
        env.removeValue(forKey: "DYLD_INSERT_LIBRARIES")
        env.removeValue(forKey: "GPG_TTY")
        return env
    }
}

// GPGLocatorTests.swift
// MailGPGTests

import XCTest
@testable import MailGPG

final class GPGLocatorTests: XCTestCase {

    /// `version(at:)` waited for the process before reading its pipes, so
    /// output beyond the pipe buffer (64 KB) hung both forever.
    func testVersion_outputLargerThanThePipeBuffer() throws {
        let script = FileManager.default.temporaryDirectory.appendingPathComponent("gpg-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: script) }
        let flood = "/usr/bin/head -c 200000 /dev/zero | /usr/bin/tr '\\0' x"
        try "#!/bin/sh\n\(flood) >&2\necho 'gpg (GnuPG) 9.9'\n\(flood)\n"
            .write(to: script, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: script.path)

        let path = script.path
        let done = expectation(description: "version returned")
        DispatchQueue.global().async {
            XCTAssertEqual(try? GPGLocator.version(at: path), "gpg (GnuPG) 9.9")
            done.fulfill()
        }
        wait(for: [done], timeout: 10)
    }
}

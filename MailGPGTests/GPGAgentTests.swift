// GPGAgentTests.swift
// MailGPGTests

import XCTest
@testable import MailGPG

/// Every test works on a config in a temporary folder: none reads or writes the
/// real `~/.gnupg` or restarts the real agent.
final class GPGAgentTests: XCTestCase {

    private let files = FileManager.default
    private var folder: URL!
    private var conf: URL!
    /// Latin-1 "für", which is not valid UTF-8.
    private let latin1Comment = Data("# f".utf8) + Data([0xFC]) + Data("r SSH\n".utf8)

    override func setUpWithError() throws {
        folder = files.temporaryDirectory.appendingPathComponent("agent-\(UUID().uuidString)")
        try files.createDirectory(at: folder, withIntermediateDirectories: true)
        conf = folder.appendingPathComponent("gpg-agent.conf")
    }

    override func tearDownWithError() throws {
        try files.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder.path)
        try files.removeItem(at: folder)
    }

    private func mode(_ url: URL) throws -> Int? {
        try files.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int
    }

    private func setMode(_ mode: Int, _ url: URL) throws {
        try files.setAttributes([.posixPermissions: mode], ofItemAtPath: url.path)
    }

    private func write() throws {
        try GPGAgent.writePinentry(path: "/new/pinentry-mac", to: conf)
    }

    /// An executable file whose name passes for a macOS pinentry.
    private func makePinentry(_ name: String = "pinentry-mac") throws -> String {
        let url = folder.appendingPathComponent(name)
        try Data("#!/bin/sh\n".utf8).write(to: url)
        try setMode(0o700, url)
        return url.path
    }

    // MARK: - Writing

    func testWrite_keepsEveryOtherLineByteForByte() throws {
        let before = latin1Comment + Data("default-cache-ttl 3600\r\n\n#pinentry-program /mine\n".utf8)
        let after = Data("  enable-ssh-support".utf8)
        try (before + Data("pinentry-program /old\n".utf8) + after).write(to: conf)

        try write()
        let expected = before + after + Data("\npinentry-program /new/pinentry-mac\n".utf8)
        XCTAssertEqual(try Data(contentsOf: conf), expected)

        try write()
        XCTAssertEqual(try Data(contentsOf: conf), expected, "A second fix changes nothing")
    }

    func testWrite_keepsTheConfigsMode() throws {
        try latin1Comment.write(to: conf)
        try setMode(0o600, conf)
        try write()
        XCTAssertEqual(try mode(conf), 0o600)
    }

    func testWrite_unreadableConfigThrowsAndStaysUnchanged() throws {
        let content = Data("default-cache-ttl 3600\n".utf8)
        try content.write(to: conf)
        try setMode(0o200, conf)
        XCTAssertThrowsError(try write())
        try setMode(0o600, conf)
        XCTAssertEqual(try Data(contentsOf: conf), content)
    }

    func testWrite_readOnlyConfigThrowsAndStaysUnchanged() throws {
        let content = Data("default-cache-ttl 3600\n".utf8)
        try content.write(to: conf)
        try setMode(0o400, conf)
        XCTAssertThrowsError(try write())
        XCTAssertEqual(try Data(contentsOf: conf), content)
        XCTAssertEqual(try mode(conf), 0o400)
    }

    func testWrite_readOnlyFolderThrowsAndConfigStaysUnchanged() throws {
        let content = Data("default-cache-ttl 3600\n".utf8)
        try content.write(to: conf)
        try setMode(0o500, folder)
        XCTAssertThrowsError(try write())
        XCTAssertEqual(try Data(contentsOf: conf), content)
    }

    func testWrite_symlinkStaysAndItsTargetChanges() throws {
        // A relative link inside a linked folder: "../" counts from the real folder.
        let dotfiles = folder.appendingPathComponent("dotfiles")
        let home = folder.appendingPathComponent("gnupg")
        try files.createDirectory(at: dotfiles.appendingPathComponent("gnupg"), withIntermediateDirectories: true)
        try files.createSymbolicLink(at: home, withDestinationURL: dotfiles.appendingPathComponent("gnupg"))
        let target = dotfiles.appendingPathComponent("agent.conf")
        try latin1Comment.write(to: target)
        conf = home.appendingPathComponent("gpg-agent.conf")
        try files.createSymbolicLink(atPath: conf.path, withDestinationPath: "../agent.conf")

        try write()
        XCTAssertEqual(try files.destinationOfSymbolicLink(atPath: conf.path), "../agent.conf")
        XCTAssertEqual(try Data(contentsOf: target),
                       latin1Comment + Data("pinentry-program /new/pinentry-mac\n".utf8))
    }

    func testWrite_symlinkToAMissingFileStaysAndCreatesIt() throws {
        try files.createSymbolicLink(atPath: conf.path, withDestinationPath: "agent.conf")
        try write()
        XCTAssertEqual(try files.destinationOfSymbolicLink(atPath: conf.path), "agent.conf")
        XCTAssertEqual(try Data(contentsOf: folder.appendingPathComponent("agent.conf")),
                       Data("pinentry-program /new/pinentry-mac\n".utf8))
    }

    func testWrite_missingFolderIsCreatedPrivate() throws {
        let home = folder.appendingPathComponent("gnupg")
        conf = home.appendingPathComponent("gpg-agent.conf")
        try write()
        XCTAssertEqual(try mode(home), 0o700)
        XCTAssertEqual(try Data(contentsOf: conf), Data("pinentry-program /new/pinentry-mac\n".utf8))
    }

    func testWrite_existingFolderKeepsItsMode() throws {
        try setMode(0o750, folder)
        try write()
        XCTAssertEqual(try mode(folder), 0o750)
    }

    // MARK: - Checking

    func testCheck_okTakesTheLastLine() throws {
        let path = try makePinentry()
        try Data("pinentry-program /old/pinentry-curses\npinentry-program \(path)\n".utf8).write(to: conf)
        XCTAssertEqual(GPGAgent.checkPinentry(conf: conf, available: nil), .ok(path: path))
    }

    func testCheck_nonMacTakesTheLastLine() throws {
        let path = try makePinentry()
        try Data("pinentry-program \(path)\npinentry-program /old/pinentry-curses\n".utf8).write(to: conf)
        XCTAssertEqual(GPGAgent.checkPinentry(conf: conf, available: path),
                       .nonMac(configured: "/old/pinentry-curses", fix: path))
    }

    func testCheck_nonMacWhenTheConfiguredPinentryIsGone() throws {
        try Data("pinentry-program /gone/pinentry-mac\n".utf8).write(to: conf)
        XCTAssertEqual(GPGAgent.checkPinentry(conf: conf, available: nil),
                       .nonMac(configured: "/gone/pinentry-mac", fix: nil))
    }

    func testCheck_nonUTF8CommentDoesNotHideTheConfiguredPinentry() throws {
        let path = try makePinentry()
        try (latin1Comment + Data("pinentry-program \(path)\r\n".utf8)).write(to: conf)
        XCTAssertEqual(GPGAgent.checkPinentry(conf: conf, available: nil), .ok(path: path))
    }

    func testCheck_withoutAConfiguredPinentry() throws {
        XCTAssertEqual(GPGAgent.checkPinentry(conf: conf, available: "/new/pinentry-mac"),
                       .fixable(path: "/new/pinentry-mac"))
        try Data("# pinentry-program /mine\n".utf8).write(to: conf)
        XCTAssertEqual(GPGAgent.checkPinentry(conf: conf, available: "/new/pinentry-mac"),
                       .fixable(path: "/new/pinentry-mac"))
        XCTAssertEqual(GPGAgent.checkPinentry(conf: conf, available: nil), .notInstalled)
    }
}

// KeyImportStateTests.swift
// MailGPGExtensionTests

import AppKit
import XCTest

/// What Manage Keys does with the clipboard and files, against a fake helper.
@MainActor
final class KeyImportStateTests: XCTestCase {

    /// Stands in for the helper.
    @MainActor
    private final class Helper {
        var imported: [Data] = []
        var refusal: Error?
        var importError: Error?
    }

    private let helper = Helper()
    private lazy var keyImport = KeyImport(
        previewKey: { [helper] _ in
            if let refusal = helper.refusal { throw refusal }
            return Self.preview
        },
        importKey: { [helper] data, fingerprint in
            XCTAssertEqual(fingerprint, Self.preview.key.fingerprint)
            if let importError = helper.importError { throw importError }
            helper.imported.append(data)
            return Self.preview.key
        })

    private static let preview = KeyImportPreview(
        key: KeyInfo(fingerprint: "AAAA", keyID: "AAAA", email: "carol@example.net",
                     addresses: ["carol@example.net"], name: "Carol",
                     trustLevel: .unknown, validity: .unknown, hasSecretKey: false, expiresAt: nil,
                     createdAt: nil, isRevoked: false),
        isUpdate: false, otherKeys: [])

    private func pasteboard(_ objects: [NSPasteboardWriting]) -> NSPasteboard {
        let pasteboard = NSPasteboard.withUniqueName()
        pasteboard.clearContents()
        if !objects.isEmpty { pasteboard.writeObjects(objects) }
        addTeardownBlock { pasteboard.releaseGlobally() }
        return pasteboard
    }

    private func file(_ data: Data) throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID().uuidString).gpg")
        try data.write(to: url)
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }
        return url
    }

    func testClipboardTextIsImportedOnlyOnceConfirmed() async {
        await keyImport.readClipboard(pasteboard(["the key" as NSString]))
        XCTAssertEqual(keyImport.candidate?.data, Data("the key".utf8))
        XCTAssertTrue(keyImport.isPending, "The panel opens on the key again")
        XCTAssertEqual(helper.imported, [])
        await keyImport.confirm()
        XCTAssertEqual(helper.imported, [Data("the key".utf8)], "Exactly the bytes shown")
        XCTAssertFalse(keyImport.isPending)
        await keyImport.confirm()
        XCTAssertEqual(helper.imported.count, 1)
    }

    func testCancelImportsNothing() async {
        await keyImport.readClipboard(pasteboard(["the key" as NSString]))
        keyImport.cancel()
        await keyImport.confirm()
        XCTAssertEqual(helper.imported, [])
        XCTAssertFalse(keyImport.isPending)
    }

    /// Binary keys arrive as files, also when copied in Finder.
    func testFilesAreReadAsBytes() async throws {
        let bytes = Data([0x99, 0x00, 0xFF, 0x80])
        let url = try file(bytes)
        await keyImport.read(url)
        XCTAssertEqual(keyImport.candidate?.data, bytes)
        keyImport.cancel()
        await keyImport.readClipboard(pasteboard([url as NSURL]))
        XCTAssertEqual(keyImport.candidate?.data, bytes)
    }

    /// A file can take long to open: macOS asks for permission first, or it is on a slow network drive.
    func testSlowFileLeavesThePanelUsable() async throws {
        let canOpen = DispatchSemaphore(value: 0)
        let keyImport = KeyImport(
            previewKey: { _ in Self.preview },
            importKey: { _, _ in Self.preview.key },
            readFile: { _ in
                XCTAssertFalse(Thread.isMainThread, "The panel would freeze until the file opens")
                XCTAssertEqual(canOpen.wait(timeout: .now() + 2), .success, "The test never went on")
                return Data("slow".utf8)
            })
        let url = try file(Data("x".utf8))
        let reading = Task { await keyImport.read(url) }
        try await Task.sleep(for: .milliseconds(100))
        XCTAssertTrue(keyImport.isWorking, "The panel shows that it is busy")
        await keyImport.readClipboard(pasteboard(["the key" as NSString]))
        XCTAssertNil(keyImport.candidate, "One key at a time")
        canOpen.signal()
        await reading.value
        XCTAssertEqual(keyImport.candidate?.data, Data("slow".utf8))
        XCTAssertFalse(keyImport.isWorking)
    }

    func testEmptyClipboardAndTwoFilesAreRefused() async throws {
        await keyImport.readClipboard(pasteboard([]))
        XCTAssertEqual(keyImport.failure?.title, "No key on the clipboard")
        await keyImport.readClipboard(pasteboard([try file(Data()) as NSURL, try file(Data()) as NSURL]))
        XCTAssertEqual(keyImport.failure?.title, "More than one key")
        XCTAssertNil(keyImport.candidate)
    }

    func testUnreadableAndHugeFilesAreRefused() async throws {
        await keyImport.read(URL(fileURLWithPath: "/nonexistent/key.asc"))
        XCTAssertEqual(keyImport.failure?.title, "The file can't be read")
        let locked = try file(Data("key".utf8))
        try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: locked.path)
        await keyImport.read(locked)
        XCTAssertEqual(keyImport.failure?.title, "The file can't be read")
        await keyImport.read(try file(Data(count: 10_000_001)))
        XCTAssertEqual(keyImport.failure?.title, "No key in this file")
        XCTAssertNil(keyImport.candidate)
    }

    func testRefusalsFromTheHelperAreExplained() async throws {
        let url = try file(Data("x".utf8))
        for (code, title) in [(GPGXPCError.secretKey, "This is a secret key"), (.severalKeys, "More than one key"),
                              (.noKey, "No key in this file"), (.gpgNotFound, "The key can't be checked")] {
            helper.refusal = GPGXPCError.make(code)
            await keyImport.read(url)
            XCTAssertEqual(keyImport.failure?.title, title)
            XCTAssertNil(keyImport.candidate)
        }
        helper.refusal = nil
        await keyImport.read(url)
        XCTAssertNil(keyImport.failure, "A key that can be read replaces the message")
        helper.importError = GPGXPCError.make(.gpgFailed, message: "disk full")
        await keyImport.confirm()
        XCTAssertEqual(keyImport.failure, .init(title: "The key was not imported", message: "disk full"))
        XCTAssertNil(keyImport.candidate)
        keyImport.dismissFailure()
        XCTAssertFalse(keyImport.isPending)
    }
}

// KeyserverListTests.swift
// MailGPGExtensionTests – the keyserver list the extension stores for the helper.

import XCTest

/// Each `GPGService` made here stands for one start of the Mail extension.
final class KeyserverListTests: XCTestCase {

    private var defaults: UserDefaults!
    private let suite = "KeyserverListTests-\(UUID().uuidString)"

    /// What the helper reads (`GPGServiceImpl.currentKeyservers()`).
    private var stored: [String]? { defaults.stringArray(forKey: "keyservers") }

    override func setUpWithError() throws {
        try super.setUpWithError()
        defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
    }

    override func tearDownWithError() throws {
        defaults.removePersistentDomain(forName: suite)
        try super.tearDownWithError()
    }

    func testAFirstStartStoresTheDefaults() {
        XCTAssertNil(stored)
        let service = GPGService(defaultsSuite: suite)
        XCTAssertEqual(stored, GPGService.defaultKeyservers)
        XCTAssertEqual(service.getKeyservers(), GPGService.defaultKeyservers)
    }

    func testAChangedListIsKept() {
        GPGService(defaultsSuite: suite).setKeyservers(["hkps://keys.example.com"])
        XCTAssertEqual(GPGService(defaultsSuite: suite).getKeyservers(), ["hkps://keys.example.com"])
        XCTAssertEqual(stored, ["hkps://keys.example.com"])
    }

    func testAnEmptiedListStaysEmptyUntilItIsReset() {
        GPGService(defaultsSuite: suite).setKeyservers([])
        let restarted = GPGService(defaultsSuite: suite)
        XCTAssertEqual(restarted.getKeyservers(), [])
        XCTAssertEqual(stored, [])

        // What "Reset to Defaults" does.
        restarted.setKeyservers(GPGService.defaultKeyservers)
        XCTAssertEqual(GPGService(defaultsSuite: suite).getKeyservers(), GPGService.defaultKeyservers)
    }
}

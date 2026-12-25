// KeyDetailViewTests.swift
// MailGPGExtensionTests

import AppKit
import SwiftUI
import XCTest

/// What the key page in Manage Keys shows, read from its accessibility tree.
@MainActor
final class KeyDetailViewTests: XCTestCase {

    private func key(_ addresses: [String], verified: Set<String> = []) -> KeyInfo {
        KeyInfo(fingerprint: String(repeating: "AB12", count: 10), keyID: "AB12AB12", email: addresses.first ?? "",
                addresses: addresses, name: "Mallory", trustLevel: .unknown, validity: .unknown, hasSecretKey: false,
                expiresAt: nil, createdAt: nil, isRevoked: false, emails: addresses, locallyVerified: verified)
    }

    /// Every text on the page.
    private func texts(for key: KeyInfo) async throws -> [String] {
        // SwiftUI builds the tree only once an assistive app asks for it, which is what this says.
        NSApplication.shared.accessibilitySetValue(
            true, forAttribute: NSAccessibility.Attribute(rawValue: "AXEnhancedUserInterface"))
        // High enough for the whole list: it builds only the rows in sight.
        let window = NSWindow(contentViewController: NSHostingController(
            rootView: KeyDetailView(key: key, onDeleted: {}).frame(width: 340, height: 900)))
        window.isReleasedWhenClosed = false
        window.orderFrontRegardless()
        defer { window.close() }
        var found: [String] = []
        for _ in 0..<100 {
            found = Self.texts(in: window)
            if found.contains("Delete Key") { return found }
            try await Task.sleep(for: .milliseconds(50))
        }
        XCTFail("The page did not appear: \(found)")
        return found
    }

    /// SwiftUI's elements and the table rows answer the accessibility calls without adopting the protocol.
    private static func texts(in element: NSObject) -> [String] {
        func answer(_ call: String, _ argument: String? = nil) -> Any? {
            let selector = Selector(call)
            return element.responds(to: selector)
                ? element.perform(selector, with: argument)?.takeUnretainedValue() : nil
        }
        var children = answer("accessibilityChildren") as? [NSObject] ?? []
        if children.isEmpty {
            children = answer("accessibilityAttributeValue:", "AXChildren") as? [NSObject] ?? []
        }
        return ["accessibilityLabel", "accessibilityValue"].compactMap { answer($0) as? String }
            + children.flatMap(texts(in:))
    }

    func testEveryAddressIsShownBeforeVerifying() async throws {
        let shown = try await texts(for: key(["mallory@example.com", "bob@example.com"]))
        XCTAssertTrue(shown.contains("I have verified and trust this key"), "\(shown)")
        XCTAssertTrue(shown.contains("Addresses"), "\(shown)")
        XCTAssertTrue(shown.contains("mallory@example.com"), "\(shown)")
        XCTAssertTrue(shown.contains("bob@example.com"), "\(shown)")
        XCTAssertFalse(shown.contains { $0.hasPrefix("Not verified for") }, "\(shown)")
    }

    func testUnverifiedAddressIsMarkedWhenOthersAreVerified() async throws {
        let shown = try await texts(for: key(["mallory@example.com", "bob@example.com"],
                                             verified: ["mallory@example.com"]))
        XCTAssertTrue(shown.contains("bob@example.com"), "\(shown)")
        XCTAssertTrue(shown.contains("Not verified for: bob@example.com"), "\(shown)")
    }

    func testKeyWithOneAddressOrNone() async throws {
        for (addresses, value) in [(["mallory@example.com"], "mallory@example.com"), ([], "—")] {
            let shown = try await texts(for: key(addresses))
            let label = try XCTUnwrap(shown.firstIndex(of: "Email"), "\(shown)")
            XCTAssertEqual(shown[label + 1], value)
        }
    }
}

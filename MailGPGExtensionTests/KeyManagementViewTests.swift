// KeyManagementViewTests.swift
// MailGPGExtensionTests

import AppKit
import SwiftUI
import XCTest

/// What Manage Keys shows and lets you choose, driven through its accessibility tree.
@MainActor
final class KeyManagementViewTests: XCTestCase {

    private var preferred: String?
    private var secretKeys: [KeyInfo] = []
    private var publicKeys: [KeyInfo] = []
    private var window: NSWindow?

    override func tearDown() async throws {
        window?.close()
        window = nil
    }

    private func key(_ name: String, expired: Bool = false, revoked: Bool = false,
                     signing: KeyInfo.Signing = .available) -> KeyInfo {
        let address = "\(name.lowercased())@example.com"
        return KeyInfo(fingerprint: name, keyID: "AB12AB12", email: address, name: name,
                       trustLevel: .ultimate, validity: .ultimate, hasSecretKey: true,
                       expiresAt: expired ? Date(timeIntervalSinceNow: -86_400) : nil, createdAt: nil,
                       isRevoked: revoked, emails: expired || revoked ? [] : [address], signing: signing)
    }

    private func open() {
        // SwiftUI builds the tree only once an assistive app asks for it, which is what this says.
        NSApplication.shared.accessibilitySetValue(
            true, forAttribute: NSAccessibility.Attribute(rawValue: "AXEnhancedUserInterface"))
        let view = KeyManagementView(keyImport: KeyImport(), helper: .init(
            secretKeys: { self.secretKeys }, publicKeys: { self.publicKeys },
            preferredKey: { self.preferred }, setPreferredKey: { self.preferred = $0 }))
        let window = NSWindow(contentViewController: NSHostingController(
            rootView: NavigationStack { view }.frame(width: 340, height: 700)))
        window.isReleasedWhenClosed = false
        window.orderFrontRegardless()
        self.window = window
    }

    /// The first element with `text` in its label or value, once there is one.
    private func element(_ text: String) async throws -> AccessibleElement {
        for _ in 0..<100 {
            if let found = tree().first(where: { $0.says(text) }) { return found }
            try await Task.sleep(for: .milliseconds(50))
        }
        return try XCTUnwrap(nil, "No \(text) in \(tree().map(\.description))")
    }

    private func tree() -> [AccessibleElement] {
        window.map { AccessibleElement(object: $0).withDescendants } ?? []
    }

    /// The row of the key called `name`; each name is in its row's label.
    private func isDefault(_ name: String) -> Bool {
        tree().contains { $0.says("\(name)@example.com") && $0.says("Default signing key") }
    }

    func testOnlyKeysThatCanSignCanBeChosen() async throws {
        secretKeys = [key("alice"), key("expired", expired: true), key("revoked", revoked: true),
                      key("subkey", signing: .expired), key("missing", signing: .missing)]
        open()
        for (name, reason) in [("expired", "Can't sign: expired"), ("revoked", "Can't sign: revoked"),
                               ("subkey", "Can't sign: signing subkey expired"),
                               ("missing", "Can't sign: no signing subkey usable on this Mac")] {
            let row = try await element("\(name)@example.com")
            _ = row.press()
            try await Task.sleep(for: .milliseconds(100))
            XCTAssertNil(preferred, name)
            XCTAssertNotEqual(row.role, "AXButton", name)
            XCTAssertTrue(tree().contains { $0.says(reason) }, reason)
        }
        let alice = try await element("alice@example.com")
        XCTAssertTrue(alice.press())
        _ = try await element("Default signing key")
        XCTAssertEqual(preferred, "alice")
        XCTAssertTrue(isDefault("alice"))
    }

    func testStoredDefaultThatCannotSignIsNotShownAsDefault() async throws {
        for stored in [key("stored", expired: true), key("stored", revoked: true), key("stored", signing: .expired)] {
            secretKeys = [stored, key("alice")]
            preferred = "stored"
            open()
            _ = try await element("alice@example.com")
            XCTAssertFalse(tree().contains { $0.says("Default signing key") })
            window?.close()
        }
    }

    func testEmptyPublicKeyringSaysSo() async throws {
        open()
        let tab = try await element("All Public Keys")
        _ = tab.press()
        _ = try await element("No Public Keys")
        XCTAssertFalse(tree().contains { $0.says("No Results") })
    }

    func testSearchWithoutHitsKeepsTheSearchScreen() async throws {
        publicKeys = [key("alice")]
        try await openPublicKeys(showing: "alice@example.com")
        try search("nobody")
        _ = try await element("No Results")
        XCTAssertFalse(tree().contains { $0.says("No Public Keys") })
    }

    func testSearchFindsAKeyByNameAndAnyOfItsAddresses() async throws {
        let live = KeyInfo(fingerprint: "live", keyID: "AB12AB12", email: "carol@example.com",
                           addresses: ["carol@example.com", "Expired@example.org"], name: "Caroline",
                           trustLevel: .unknown, validity: .unknown, hasSecretKey: false, expiresAt: nil,
                           createdAt: nil, isRevoked: false, emails: ["carol@example.com"],
                           revokedAddresses: ["Revoked@example.org"])
        publicKeys = [key("alice", expired: true), key("bob", revoked: true), live, key("other")]
        for (text, found) in [("Alice@example", "alice@example.com"), ("bob@example", "bob@example.com"),
                              ("expired@example", "carol@example.com"), ("revoked@example", "carol@example.com"),
                              ("carol@", "carol@example.com"), ("caroline", "carol@example.com")] {
            try await openPublicKeys(showing: "other@example.com")
            try search(text)
            try await waitUntilGone("other@example.com", "\(text) was not searched for")
            let shown = tree()
            XCTAssertTrue(shown.contains { $0.says(found) }, "\(text) in \(shown.map(\.description))")
            window?.close()
        }
    }

    func testClearingTheSearchShowsAllKeysAgain() async throws {
        publicKeys = [key("alice"), key("bob")]
        try await openPublicKeys(showing: "alice@example.com")
        try search("bob")
        try await waitUntilGone("alice@example.com")
        let cell = try XCTUnwrap(searchField()?.cell as? NSSearchFieldCell)
        try XCTUnwrap(cell.cancelButtonCell).performClick(nil)
        _ = try await element("alice@example.com")
        XCTAssertEqual(searchField()?.stringValue, "")
    }

    func testSearchSetByAnAssistiveAppFilters() async throws {
        publicKeys = [key("alice"), key("bob")]
        try await openPublicKeys(showing: "alice@example.com")
        // Assistive apps reach the field through its cell.
        let field = try XCTUnwrap(searchField()?.cell)
        field.setAccessibilityValue("bob")
        _ = field.accessibilityPerformConfirm()
        try await waitUntilGone("alice@example.com")
        XCTAssertTrue(tree().contains { $0.says("bob@example.com") })
    }

    func testTabsStayInPlaceWithNothingToList() async throws {
        publicKeys = [key("alice")]
        try await openPublicKeys(showing: "alice@example.com")
        let withKeys = try await gapAboveTabs()
        try search("nobody")
        _ = try await element("No Results")
        let withoutHits = try await gapAboveTabs()
        XCTAssertEqual(withoutHits, withKeys, accuracy: 1, "No Results")
        _ = try await element("My Keys").press()
        _ = try await element("No Secret Keys")
        let withoutSecretKeys = try await gapAboveTabs()
        XCTAssertEqual(withoutSecretKeys, withKeys, accuracy: 1, "No Secret Keys")
    }

    /// From the top of the panel to the tabs once the layout has settled.
    private func gapAboveTabs() async throws -> CGFloat {
        try await Task.sleep(for: .milliseconds(500))
        let window = try XCTUnwrap(window)
        let tabs = try await element("All Public Keys")
        return window.convertToScreen(window.contentLayoutRect).maxY - tabs.frame.maxY
    }

    private func openPublicKeys(showing address: String) async throws {
        open()
        let tab = try await element("All Public Keys")
        _ = tab.press()
        _ = try await element(address)
    }

    private func waitUntilGone(_ text: String, _ message: String = "") async throws {
        for _ in 0..<100 where tree().contains(where: { $0.says(text) }) {
            try await Task.sleep(for: .milliseconds(50))
        }
        XCTAssertFalse(tree().contains { $0.says(text) }, message)
    }

    private func search(_ text: String) throws {
        let field = try XCTUnwrap(searchField(), "No search field in the panel")
        XCTAssertTrue(try XCTUnwrap(window).makeFirstResponder(field))
        let editor = try XCTUnwrap(field.currentEditor() as? NSTextView)
        editor.insertText(text, replacementRange: NSRange(location: 0, length: editor.string.utf16.count))
    }

    /// In the panel itself: Mail shows it in a popover, which has no toolbar for a field to go into.
    private func searchField() -> NSSearchField? {
        func find(in view: NSView) -> NSSearchField? {
            view as? NSSearchField ?? view.subviews.lazy.compactMap(find).first
        }
        return window?.contentView.flatMap(find)
    }
}

/// SwiftUI's elements and the table rows answer the accessibility calls without adopting the protocol.
@MainActor
private struct AccessibleElement {
    let object: NSObject

    private func answer(_ call: String, _ argument: String? = nil) -> Any? {
        let selector = Selector(call)
        return object.responds(to: selector)
            ? object.perform(selector, with: argument)?.takeUnretainedValue() : nil
    }

    var role: String { answer("accessibilityRole") as? String ?? "" }

    var description: String {
        ([role] + ["accessibilityLabel", "accessibilityValue"].compactMap { answer($0) as? String })
            .joined(separator: " | ")
    }

    func says(_ text: String) -> Bool { description.contains(text) }

    var withDescendants: [AccessibleElement] {
        var children = answer("accessibilityChildren") as? [NSObject] ?? []
        if children.isEmpty {
            children = answer("accessibilityAttributeValue:", "AXChildren") as? [NSObject] ?? []
        }
        return [self] + children.flatMap { AccessibleElement(object: $0).withDescendants }
    }

    var frame: NSRect {
        let selector = Selector(("accessibilityFrame"))
        guard object.responds(to: selector) else { return .zero }
        typealias Frame = @convention(c) (NSObject, Selector) -> NSRect
        return unsafeBitCast(object.method(for: selector), to: Frame.self)(object, selector)
    }

    func press() -> Bool {
        let selector = Selector(("accessibilityPerformPress"))
        guard object.responds(to: selector) else { return false }
        typealias Press = @convention(c) (NSObject, Selector) -> Bool
        return unsafeBitCast(object.method(for: selector), to: Press.self)(object, selector)
    }
}

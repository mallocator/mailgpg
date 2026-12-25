// ComposePanelSizeTests.swift
// MailGPGExtensionTests

import AppKit
import XCTest

/// Mail sizes the compose panel by its controller's `preferredContentSize`.
final class ComposePanelSizeTests: XCTestCase {

    /// The bar with the reason appears once the ping fails, after the panel was sized without it (MGP-117).
    @MainActor
    func testPanelGrowsForTheHelperBarAndTheRecipients() async throws {
        for problem in [GPGXPCError.hostAppNotRunning, .gpgNotFound] { try await checkGrowth(for: problem) }
    }

    @MainActor
    private func checkGrowth(for problem: GPGXPCError) async throws {
        let state = ComposeSessionState()
        let controller = ComposeSessionViewController(
            state: state, sender: { "me@example.com" },
            helper: .init(ping: {
                // Like the real one, it answers after the panel is sized.
                try await Task.sleep(for: .milliseconds(100))
                throw GPGXPCError.make(problem)
            }))
        let window = NSWindow(contentViewController: controller)
        window.isReleasedWhenClosed = false
        window.orderFrontRegardless()
        defer { window.close() }
        let content = try XCTUnwrap(controller.children.first)
        let withoutBar = controller.preferredContentSize

        /// Waits until the panel is higher than `size` and as high as its content.
        func waitForGrowth(from size: NSSize) async throws {
            for _ in 0..<100 {
                if controller.preferredContentSize.height > size.height,
                   controller.view.frame.size == controller.preferredContentSize { break }
                try await Task.sleep(for: .milliseconds(50))
            }
            XCTAssertGreaterThan(controller.preferredContentSize.height, size.height)
            XCTAssertEqual(controller.preferredContentSize.width, size.width)
            XCTAssertEqual(controller.preferredContentSize.height, content.preferredContentSize.height.rounded(.up))
            XCTAssertEqual(controller.view.frame.size, controller.preferredContentSize)
        }

        try await waitForGrowth(from: withoutBar)
        let withBar = controller.preferredContentSize
        state.recipientKeyStatus = ["alice@example.com": .notFound, "bob@example.com": .notFound]
        try await waitForGrowth(from: withBar)
    }
}

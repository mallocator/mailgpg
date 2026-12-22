import AppKit
import XCTest

/// Mail shows a generic puzzle piece for an icon it can't load, without any error.
final class IconTests: XCTestCase {
    func testAppHasAnIcon() throws {
        let name = try XCTUnwrap(Bundle.main.object(forInfoDictionaryKey: "CFBundleIconName") as? String)
        XCTAssertNotNil(Bundle.main.image(forResource: name))
    }

    /// Mail looks up "icon-preferences" and "icon-menu" by these fixed names, the other two by Info.plist key.
    func testExtensionHasEveryIconMailLoads() throws {
        let plugIns = try XCTUnwrap(Bundle.main.builtInPlugInsURL)
        let appex = try XCTUnwrap(Bundle(url: plugIns.appendingPathComponent("MailGPGExtension.appex")))
        let nsExtension = try XCTUnwrap(appex.object(forInfoDictionaryKey: "NSExtension") as? [String: Any])
        let attributes = try XCTUnwrap(nsExtension["NSExtensionAttributes"] as? [String: Any])
        let compose = try XCTUnwrap(attributes["MEComposeSession"] as? [String: String])
        let security = try XCTUnwrap(attributes["MEMessageSecurity"] as? [String: String])

        let names = [
            "icon-preferences", "icon-menu",
            try XCTUnwrap(compose["MEComposeIcon"]), try XCTUnwrap(security["MEMessageSecurityIcon"]),
        ]
        for name in names {
            XCTAssertNotNil(appex.image(forResource: name), name)
        }
    }
}

// EmailAddressTests.swift
// MailGPGExtensionTests

import MailKit
import XCTest

/// Pins the address keys are looked up by, out of what Mail passes (MGP-158).
final class EmailAddressTests: XCTestCase {

    func testBareAddressIgnoresAnglesInAQuotedName() {
        XCTAssertEqual(MEEmailAddress(rawString: #""bob@example.com <bob@example.com>" <bob@example.com>"#).bareAddress,
                       "bob@example.com")
        XCTAssertEqual(MEEmailAddress(rawString: #""a<b" <x@example.com>"#).bareAddress, "x@example.com")
    }

    func testBareAddressOfPlainBracketedUpperCaseAndEmptyAddresses() {
        XCTAssertEqual(MEEmailAddress(rawString: "bob@example.com").bareAddress, "bob@example.com")
        XCTAssertEqual(MEEmailAddress(rawString: "Bob <bob@example.com>").bareAddress, "bob@example.com")
        XCTAssertEqual(MEEmailAddress(rawString: "Bob <Bob@Example.COM>").bareAddress, "bob@example.com")
        XCTAssertEqual(MEEmailAddress(rawString: "").bareAddress, "")
    }
}

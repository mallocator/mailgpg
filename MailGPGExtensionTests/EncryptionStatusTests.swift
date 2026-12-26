// EncryptionStatusTests.swift
// MailGPGExtensionTests

import XCTest

/// What the compose panel says about encryption (MGP-203).
final class EncryptionStatusTests: XCTestCase {

    private func encryption(_ statuses: RecipientKeyStatus...) -> EncryptionStatus {
        let state = ComposeSessionState()
        for (index, status) in statuses.enumerated() {
            state.recipientKeyStatus["recipient\(index)@example.com"] = status
        }
        return state.encryption
    }

    func testCheckingWhileALookupRuns() {
        XCTAssertEqual(encryption(.loading), .checking)
        XCTAssertEqual(encryption(.found, .loading), .checking)
    }

    func testKnownProblemShowsAlsoWhileALookupRuns() {
        for problem in [RecipientKeyStatus.notFound, .keyChanged, .keyRevoked] {
            let expected = EncryptionStatus.unavailable("Some recipients have no usable key.")
            XCTAssertEqual(encryption(.found, problem), expected)
            XCTAssertEqual(encryption(.loading, .found, problem), expected)
        }
        let failed = RecipientKeyStatus.lookupFailed("GnuPG rejects its configuration.")
        let reason = EncryptionStatus.unavailable("GnuPG rejects its configuration.")
        XCTAssertEqual(encryption(.found, failed), reason)
        XCTAssertEqual(encryption(.loading, .notFound, failed), reason)
    }

    func testNoLookupRunning() {
        XCTAssertEqual(encryption(), .noRecipients)
        XCTAssertEqual(encryption(.found, .found), .available)
    }
}

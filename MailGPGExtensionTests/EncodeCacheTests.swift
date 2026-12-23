// EncodeCacheTests.swift
// MailGPGExtensionTests

import MailKit
import XCTest

private final class SigningMessage: MEMessage {
    static let uuid = "MGP-107"
    static let data = Data("Subject: Hi\r\n\r\nHello".utf8)

    override var fromAddress: MEEmailAddress { MEEmailAddress(rawString: "") }
    override var toAddresses: [MEEmailAddress] { [] }
    override var ccAddresses: [MEEmailAddress] { [] }
    override var bccAddresses: [MEEmailAddress] { [] }
    override var headers: [String: [String]]? { ["X-Universally-Unique-Identifier": [Self.uuid]] }
    override var rawData: Data? { Self.data }
}

private final class SigningContext: MEComposeContext {
    override var shouldSign: Bool { true }
    override var shouldEncrypt: Bool { false }
}

private func makeFake<T: NSObject>(_ type: T.Type) -> T {
    (type as NSObject.Type).init() as! T
}

final class EncodeCacheTests: XCTestCase {

    /// Mail doesn't report every closed window, so nothing else empties the
    /// cache of sent messages (MGP-107).
    func testEncodeCacheStaysWithinItsLimit() {
        let handler = MessageSecurityHandler()
        let keys = (0..<100).map { "message \($0)" }
        for key in keys {
            handler.storeEncodeResult(
                MEMessageEncodingResult(encodedMessage: nil, signingError: nil, encryptionError: nil), for: key)
        }
        XCTAssertEqual(keys.filter { handler.cachedEncodeResult(for: $0) != nil },
                       Array(keys.suffix(MessageSecurityHandler.encodeCacheLimit)))
    }

    /// Mail encodes one message several times: after the first, `encode`
    /// answers with the stored result, also with other messages sent meanwhile.
    func testRepeatedEncodeSharesTheResult() throws {
        let handler = MessageSecurityHandler()
        let result = MEMessageEncodingResult(encodedMessage: nil, signingError: nil, encryptionError: nil)
        let key = try XCTUnwrap(OutgoingMessage.cacheKey(
            messageUUID: SigningMessage.uuid, shouldSign: true, shouldEncrypt: false,
            addresses: [], recipients: OutgoingMessage.Recipients(), rawData: SigningMessage.data))
        let stored = ObjectIdentifier(result)
        handler.storeEncodeResult(result, for: key)
        for other in 1..<MessageSecurityHandler.encodeCacheLimit {
            handler.storeEncodeResult(
                MEMessageEncodingResult(encodedMessage: nil, signingError: nil, encryptionError: nil), for: "\(other)")
        }

        let answered = expectation(description: "both calls answered")
        answered.expectedFulfillmentCount = 2
        for _ in 1...2 {
            handler.encode(makeFake(SigningMessage.self), composeContext: makeFake(SigningContext.self)) {
                XCTAssertEqual(ObjectIdentifier($0), stored)
                answered.fulfill()
            }
        }
        wait(for: [answered], timeout: 10)
    }
}

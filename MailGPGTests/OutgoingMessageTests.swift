// OutgoingMessageTests.swift
// MailGPGTests

import XCTest
@testable import MailGPG

final class OutgoingMessageTests: XCTestCase {

    private typealias Recipients = OutgoingMessage.Recipients

    private func recipients(visible: [String], blind: [String] = [],
                            status: [String: RecipientKeyStatus]?,
                            fingerprints: [String: String] = [:]) -> Result<Recipients, OutgoingMessage.RecipientProblem> {
        OutgoingMessage.recipients(visible: visible, blind: blind, status: status, fingerprints: fingerprints)
    }

    // MARK: - Offer policy (Only offer PGP to known correspondents)

    private func key(for address: String, locallyVerified: Bool) -> KeyInfo {
        KeyInfo(fingerprint: "AABBCCDD112233441122334411223344AABBCCDD", keyID: "AABBCCDD",
                email: address, name: "", trustLevel: .unknown, validity: .full,
                hasSecretKey: false, expiresAt: nil, createdAt: nil, isRevoked: false,
                emails: [address], addressValidity: [address: .full],
                locallyVerified: locallyVerified ? [address] : [])
    }

    /// MGP-57: a lookup fetched Bob's key from a keyserver and imported it. Even
    /// with full validity from an introducer, that is no evidence of PGP use.
    func testOfferWithholdsForKeyserverOnlyKey() {
        let offer = OutgoingMessage.offer(to: ["bob@example.com"], status: ["bob@example.com": .found],
                                          keys: ["bob@example.com": key(for: "bob@example.com", locallyVerified: false)],
                                          hasEvidence: { _ in false })
        XCTAssertEqual(offer, OutgoingMessage.Offer(canSign: false, canEncrypt: false))
    }

    func testOfferBothForLocallyVerifiedKey() {
        let offer = OutgoingMessage.offer(to: ["bob@example.com"], status: ["bob@example.com": .found],
                                          keys: ["bob@example.com": key(for: "bob@example.com", locallyVerified: true)],
                                          hasEvidence: { _ in false })
        XCTAssertEqual(offer, .both)
    }

    func testOfferSignOnlyForEvidenceWithoutKey() {
        let offer = OutgoingMessage.offer(to: ["bob@example.com"], status: ["bob@example.com": .notFound],
                                          keys: [:], hasEvidence: { _ in true })
        XCTAssertEqual(offer, OutgoingMessage.Offer(canSign: true, canEncrypt: false))
    }

    func testOfferBothWhileLookupRuns() {
        let offer = OutgoingMessage.offer(to: ["bob@example.com", "carol@example.com"],
                                          status: ["bob@example.com": .notFound, "carol@example.com": .loading],
                                          keys: [:], hasEvidence: { _ in false })
        XCTAssertEqual(offer, .both)
    }

    // MARK: - Signing key (MGP-61)

    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func secretKey(_ fingerprint: String, emails: [String] = ["me@example.com"],
                           created: TimeInterval = 0, expires: TimeInterval? = nil,
                           revoked: Bool = false, canEncrypt: Bool = true, canDecrypt: Bool = true,
                           signing: KeyInfo.Signing = .available) -> KeyInfo {
        KeyInfo(fingerprint: fingerprint, keyID: String(fingerprint.suffix(8)),
                email: emails.first ?? "", name: "", trustLevel: .ultimate, validity: .ultimate,
                hasSecretKey: true, expiresAt: expires.map { now.addingTimeInterval($0) },
                createdAt: now.addingTimeInterval(created), isRevoked: revoked, emails: emails,
                canEncrypt: canEncrypt, canDecrypt: canDecrypt, signing: signing)
    }

    private func signer(_ keys: [KeyInfo], preferred: String? = nil) -> String? {
        OutgoingMessage.signingKey(for: "me@example.com", in: keys, preferred: preferred, at: now)?.fingerprint
    }

    func testSignerIsTheNewestMatchingKey() {
        XCTAssertEqual(signer([secretKey("OLD", created: -100), secretKey("NEW", created: -10),
                               secretKey("MID", created: -50)]), "NEW")
    }

    func testPreferredKeyWinsAmongMatchingKeys() {
        XCTAssertEqual(signer([secretKey("OLD", created: -100), secretKey("NEW", created: -10)],
                              preferred: "OLD"), "OLD")
    }

    func testPreferredKeyForAnotherAddressDoesNotSign() {
        let keys = [secretKey("OTHER", emails: ["work@example.com"], created: -1),
                    secretKey("MINE", created: -100)]
        XCTAssertEqual(signer(keys, preferred: "OTHER"), "MINE")
    }

    func testRevokedAndExpiredKeysDoNotSign() {
        let keys = [secretKey("REVOKED", created: -1, revoked: true),
                    secretKey("EXPIRED", created: -2, expires: -1),
                    secretKey("LIVE", created: -100, expires: 100)]
        XCTAssertEqual(signer(keys), "LIVE")
        XCTAssertEqual(signer(keys, preferred: "REVOKED"), "LIVE")
    }

    /// MGP-139: gpg refuses to sign with such a key, and another one could.
    func testKeysThatCannotSignAreSkipped() {
        for signing in [KeyInfo.Signing.expired, .missing] {
            let keys = [secretKey("OLDER", created: -200), secretKey("SIGNS", created: -100),
                        secretKey("CANNOT", created: -10, signing: signing)]
            XCTAssertEqual(signer(keys), "SIGNS")
            XCTAssertEqual(signer(keys, preferred: "CANNOT"), "SIGNS")
            XCTAssertNil(signer([keys[2]], preferred: "CANNOT"))
        }
    }

    /// MGP-186: Manage Keys offers a key as the default exactly when it could sign for one of its addresses.
    func testSigningProblemNamesEveryKeyThatIsSkipped() {
        let cases: [(KeyInfo, String?)] = [
            (secretKey("LIVE", expires: 100), nil),
            (secretKey("REVOKED", expires: -1, revoked: true), "revoked"),
            (secretKey("EXPIRED", expires: -1, signing: .expired), "expired"),
            (secretKey("SUBKEY", signing: .expired), "signing subkey expired"),
            (secretKey("MISSING", signing: .missing), "no signing subkey usable on this Mac"),
            (secretKey("NOADDRESS", emails: []), "no usable address"),
        ]
        for (key, problem) in cases {
            XCTAssertEqual(key.signingProblem(at: now), problem)
            XCTAssertEqual(signer([key]) == nil, problem != nil, key.fingerprint)
        }
    }

    func testNoSignerWithoutAMatchingUsableKey() {
        XCTAssertNil(signer([secretKey("OTHER", emails: ["work@example.com"]),
                             secretKey("EXPIRED", expires: 0)]))
        XCTAssertNil(signer([]))
    }

    func testKeyExpiringNowIsNotUsable() {
        XCTAssertFalse(secretKey("K", expires: 0).isUsable(at: now))
        XCTAssertTrue(secretKey("K", expires: 1).isUsable(at: now))
        XCTAssertTrue(secretKey("K").isUsable(at: now))
        XCTAssertFalse(secretKey("K", revoked: true).isUsable(at: now))
    }

    // MARK: - Key for the Sent copy (MGP-89)

    private func sentCopyKey(_ keys: [KeyInfo], preferred: String? = nil) -> String? {
        OutgoingMessage.sentCopyKey(for: "me@example.com", in: keys, preferred: preferred, at: now)?.fingerprint
    }

    func testSentCopyUsesTheSignerWhenItCanEncrypt() {
        let keys = [secretKey("OTHER", emails: ["work@example.com"], created: -1),
                    secretKey("OLD", created: -100), secretKey("NEW", created: -10)]
        XCTAssertEqual(sentCopyKey(keys), "NEW")
        XCTAssertEqual(sentCopyKey(keys, preferred: "OLD"), "OLD")
    }

    func testSentCopySkipsASignOnlySignerForAnotherKeyOfTheAddress() {
        let keys = [secretKey("OTHER", emails: ["work@example.com"], created: -1),
                    secretKey("SIGNONLY", created: -10, canEncrypt: false),
                    secretKey("MINE", created: -100)]
        XCTAssertEqual(signer(keys, preferred: "SIGNONLY"), "SIGNONLY")
        XCTAssertEqual(sentCopyKey(keys, preferred: "SIGNONLY"), "MINE")
    }

    func testSentCopyFallsBackToAnyOwnKeyThatCanEncrypt() {
        let other = secretKey("OTHER", emails: ["work@example.com"])
        XCTAssertEqual(sentCopyKey([secretKey("SIGNONLY", canEncrypt: false), other]), "OTHER")
        XCTAssertEqual(sentCopyKey([secretKey("WORKSIGN", emails: ["work@example.com"], canEncrypt: false), other]),
                       "OTHER")
    }

    /// MGP-139
    func testSentCopyUsesAnOwnKeyThatCannotSign() {
        let other = secretKey("OTHER", emails: ["work@example.com"], created: -1)
        let encryptOnly = secretKey("ENCRYPTONLY", created: -10, signing: .missing)
        XCTAssertEqual(sentCopyKey([other, encryptOnly]), "ENCRYPTONLY")
        XCTAssertEqual(sentCopyKey([encryptOnly, secretKey("SIGNONLY", created: -5, canEncrypt: false)]),
                       "ENCRYPTONLY")
        // The key that signs comes first when it can encrypt.
        XCTAssertEqual(sentCopyKey([encryptOnly, secretKey("BOTH", created: -100)]), "BOTH")
    }

    func testNoSentCopyKeyWhenNoUsableKeyCanEncrypt() {
        XCTAssertNil(sentCopyKey([secretKey("SIGNONLY", canEncrypt: false),
                                  secretKey("REVOKED", revoked: true), secretKey("EXPIRED", expires: -1)]))
        XCTAssertNil(sentCopyKey([]))
    }

    func testNoSentCopyKeyErrorNamesTheReason() {
        let signOnly = secretKey("SIGNONLY", canEncrypt: false)
        let offline = secretKey("OFFLINE", canDecrypt: false)
        let expired = secretKey("EXPIRED", expires: -1, canDecrypt: false)
        for (keys, reason) in [([], "None of your own keys can encrypt"),
                               ([signOnly, expired], "None of your own keys can encrypt"),
                               ([signOnly, offline], "The secret half of your encryption subkey is not on this Mac")] {
            XCTAssertNil(sentCopyKey(keys))
            let error = OutgoingMessage.noSentCopyKeyError(in: keys, at: now)
            XCTAssertEqual(error.code, 8)
            XCTAssertTrue(error.localizedDescription.hasPrefix(reason), error.localizedDescription)
        }
    }

    /// MGP-212
    func testSentCopySkipsAKeyThatCannotDecryptHere() {
        let offline = secretKey("OFFLINE", created: -1, canDecrypt: false)
        let other = secretKey("OTHER", emails: ["work@example.com"], created: -10)
        XCTAssertEqual(sentCopyKey([offline, other], preferred: "OFFLINE"), "OTHER")
        XCTAssertEqual(sentCopyKey([offline, other, secretKey("MINE", created: -100)], preferred: "OFFLINE"), "MINE")
    }

    // MARK: - Missing message data

    func testMissingDataFailsSignOnly() {
        let errors = OutgoingMessage.missingDataErrors(shouldSign: true, shouldEncrypt: false)
        XCTAssertEqual(errors.signing?.code, 6)
        XCTAssertNil(errors.encryption)
    }

    func testMissingDataFailsEncryptOnly() {
        let errors = OutgoingMessage.missingDataErrors(shouldSign: false, shouldEncrypt: true)
        XCTAssertNil(errors.signing)
        XCTAssertEqual(errors.encryption?.code, 6)
    }

    func testMissingDataFailsSignAndEncrypt() {
        let errors = OutgoingMessage.missingDataErrors(shouldSign: true, shouldEncrypt: true)
        XCTAssertEqual(errors.signing?.code, 6)
        XCTAssertEqual(errors.encryption?.code, 6)
    }

    // MARK: - Recipients

    func testEveryRecipientWithAKeyIsEncryptedTo() {
        let result = recipients(visible: ["a@x", "b@x"], blind: ["c@x"],
                                status: ["a@x": .found, "b@x": .found, "c@x": .found],
                                fingerprints: ["a@x": "FA", "b@x": "FB", "c@x": "FC"])
        XCTAssertEqual(result, .success(Recipients(visible: ["FA", "FB"], hidden: ["FC"])))
    }

    /// Added after the last annotation run: it has no status entry yet.
    func testRecipientWithoutStatusIsRefused() {
        let result = recipients(visible: ["a@x", "new@x"], status: ["a@x": .found],
                                fingerprints: ["a@x": "FA"])
        XCTAssertEqual(result, .failure(.stillLoading(["new@x"])))
    }

    func testBlindRecipientWithoutStatusIsRefused() {
        let result = recipients(visible: ["a@x"], blind: ["new@x"], status: ["a@x": .found],
                                fingerprints: ["a@x": "FA"])
        XCTAssertEqual(result, .failure(.stillLoading(["new@x"])))
    }

    /// Send Later, a closed window, or no session header: nothing to go by.
    func testNoComposeStateIsRefused() {
        XCTAssertEqual(recipients(visible: ["a@x"], status: nil), .failure(.noComposeState))
    }

    func testNoRecipientsNeedsNoState() {
        XCTAssertEqual(recipients(visible: [""], status: nil), .success(Recipients()))
    }

    func testFoundStatusWithoutKeyIsMissing() {
        let result = recipients(visible: ["a@x"], status: ["a@x": .found])
        XCTAssertEqual(result, .failure(.missingKeys(["a@x"])))
    }

    func testProblemsAreReportedInOrderOfSeverity() {
        let status: [String: RecipientKeyStatus] = ["a@x": .loading, "b@x": .notFound, "c@x": .keyChanged]
        let fingerprints = ["c@x": "FC"]
        XCTAssertEqual(recipients(visible: ["a@x", "b@x", "c@x"], status: status, fingerprints: fingerprints),
                       .failure(.keyChanged(["c@x"])))
        var withRevoked = status
        withRevoked["d@x"] = .keyRevoked
        XCTAssertEqual(recipients(visible: ["a@x", "b@x", "c@x", "d@x"], status: withRevoked,
                                  fingerprints: fingerprints),
                       .failure(.keyRevoked(["d@x"])))
        var withFailed = status
        withFailed["e@x"] = .lookupFailed("Broken.")
        XCTAssertEqual(recipients(visible: ["a@x", "b@x", "e@x"], status: withFailed),
                       .failure(.lookupFailed(["e@x"], reason: "Broken.")))
        XCTAssertEqual(recipients(visible: ["a@x", "b@x"], status: status), .failure(.missingKeys(["b@x"])))
        XCTAssertEqual(recipients(visible: ["a@x"], status: status), .failure(.stillLoading(["a@x"])))
    }

    func testKeyServingVisibleAndBlindAddressStaysVisible() {
        let result = recipients(visible: ["a@x", "a@x"], blind: ["alias@x", "a@x"],
                                status: ["a@x": .found, "alias@x": .found],
                                fingerprints: ["a@x": "FA", "alias@x": "FA"])
        XCTAssertEqual(result, .success(Recipients(visible: ["FA"], hidden: [])))
    }

    // MARK: - Cache key

    private let message = Data("From: me@x\r\nTo: a@x\r\nSubject: Hi\r\nDate: Mon, 1 Jan 2026\r\n\r\nBody\r\n".utf8)

    private func key(uuid: String? = "U1", signer: String? = "ME", encrypt: Bool = true,
                     addresses: [String] = ["a@x"], recipients: Recipients = Recipients(visible: ["FA"]),
                     rawData: Data? = nil) -> String? {
        OutgoingMessage.cacheKey(messageUUID: uuid, signer: signer, shouldEncrypt: encrypt, hidesSubject: false,
                                 addresses: addresses, recipients: recipients, rawData: rawData ?? message)
    }

    func testNoUUIDIsNotCached() {
        XCTAssertNil(key(uuid: nil))
    }

    func testSameMessageSameKey() {
        XCTAssertEqual(key(), key())
    }

    func testVolatileHeadersDoNotChangeTheKey() {
        let resent = Data(("From: me@x\r\nTo: a@x\r\nSubject: Hi\r\nDate: Tue, 2 Jan 2026\r\n"
                         + "Message-Id: <other@x>\r\nX-Apple-Base-Url: x\r\n\r\nBody\r\n").utf8)
        XCTAssertEqual(key(), key(rawData: resent))
    }

    func testEditedBodyChangesTheKey() {
        let edited = Data("From: me@x\r\nTo: a@x\r\nSubject: Hi\r\nDate: Mon, 1 Jan 2026\r\n\r\nBody, edited\r\n".utf8)
        XCTAssertNotEqual(key(), key(rawData: edited))
    }

    func testEditedSubjectChangesTheKey() {
        let edited = Data("From: me@x\r\nTo: a@x\r\nSubject: Hello\r\nDate: Mon, 1 Jan 2026\r\n\r\nBody\r\n".utf8)
        XCTAssertNotEqual(key(), key(rawData: edited))
    }

    /// Mail's two encode calls on Send, as logged in Mail (MGP-26): the first
    /// has an empty text/plain part. Reusing its result would send that.
    func testSendWithoutPlainTextPartDoesNotMatchTheFullSend() {
        func send(plain: String) -> Data {
            Data(("From: me@x\r\nTo: a@x\r\nSubject: Hi\r\n"
                + "Content-Type: multipart/alternative; boundary=\"B\"\r\n\r\n"
                + "--B\r\nContent-Type: text/plain\r\n\r\n\(plain)\r\n"
                + "--B\r\nContent-Type: text/html\r\n\r\n<p>Body</p>\r\n--B--\r\n").utf8)
        }
        XCTAssertNotEqual(key(rawData: send(plain: "")), key(rawData: send(plain: "> Body")))
    }

    func testAddedRecipientChangesTheKey() {
        XCTAssertNotEqual(key(), key(addresses: ["a@x", "bcc:b@x"],
                                     recipients: Recipients(visible: ["FA"], hidden: ["FB"])))
    }

    func testChangedKeyChangesTheKey() {
        XCTAssertNotEqual(key(), key(recipients: Recipients(visible: ["FA2"])))
    }

    func testToggledFlagsChangeTheKey() {
        XCTAssertNotEqual(key(), key(encrypt: false))
        XCTAssertNotEqual(key(), key(signer: nil))
    }

    func testMessageWithoutHeaderEndHashesEverything() {
        let head = String(repeating: "X-Filler: y\r\n", count: 400)
        XCTAssertNotEqual(OutgoingMessage.contentDigest(Data((head + "a").utf8)),
                          OutgoingMessage.contentDigest(Data((head + "b").utf8)))
    }

    // MARK: - Status of the Sent copy

    /// The user's key: ultimate owner trust, but only the address `me@x` is verified.
    private let ownKey = KeyInfo(
        fingerprint: "AABBCCDD112233441122334411223344AABBCCDD", keyID: "AABBCCDD",
        email: "me@x", name: "", trustLevel: .ultimate, validity: .full,
        hasSecretKey: true, expiresAt: nil, createdAt: nil, isRevoked: false,
        emails: ["me@x", "alias@x"], addressValidity: ["me@x": .full, "alias@x": .marginal])

    private func sentCopyStatus(from: String = "me@x", sign: Bool, encrypt: Bool) -> SecurityStatus {
        OutgoingMessage.sentCopyStatus(of: Data("From: Me <\(from)>\r\nTo: a@x\r\n\r\nBody\r\n".utf8),
                                       shouldSign: sign, shouldEncrypt: encrypt, signerKey: ownKey)
    }

    private func ownSigner(trust: TrustLevel) -> Signer {
        Signer(email: "me@x", fingerprint: ownKey.fingerprint, trustLevel: trust,
               emails: ownKey.emails, addressValidity: ownKey.addressValidity)
    }

    /// MGP-90: the sender's key is known for an unsigned mail too, but did not sign it.
    func testSentCopyOfUnsignedMailHasNoSigner() {
        XCTAssertEqual(sentCopyStatus(sign: false, encrypt: true), .encrypted(signers: []))
    }

    func testSentCopyOfSignedMailListsTheSigner() {
        XCTAssertEqual(sentCopyStatus(sign: true, encrypt: true), .encrypted(signers: [ownSigner(trust: .full)]))
        XCTAssertEqual(sentCopyStatus(sign: true, encrypt: false), .signed(signers: [ownSigner(trust: .full)]))
    }

    func testSentCopyTrustIsThatOfTheFromAddress() {
        XCTAssertEqual(sentCopyStatus(from: "alias@x", sign: true, encrypt: false),
                       .signed(signers: [ownSigner(trust: .marginal)]))
    }
}

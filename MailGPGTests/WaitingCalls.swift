// WaitingCalls.swift
// MailGPGTests – the service's calls that answer from a queue, waited for.

import Foundation
@testable import MailGPG

extension GPGServiceImpl {

    /// Runs `call` and hands its reply to `reply` before returning.
    private func waiting<Reply>(_ call: (@escaping (Reply) -> Void) -> Void, reply: (Reply) -> Void) {
        nonisolated(unsafe) var answer: Reply?
        let answered = DispatchSemaphore(value: 0)
        call { answer = $0; answered.signal() }
        answered.wait()
        if let answer { reply(answer) }
    }

    func signAndWait(data: Data, signerKeyID: String, reply: (Data?, Error?) -> Void) {
        waiting({ done in sign(data: data, signerKeyID: signerKeyID) { done(($0, $1)) } },
                reply: { reply($0.0, $0.1) })
    }

    func signAndEncryptAndWait(data: Data, signerKeyID: String, recipientFingerprints: [String],
                               hiddenRecipientFingerprints: [String], reply: (Data?, Error?) -> Void) {
        waiting({ done in
            signAndEncrypt(data: data, signerKeyID: signerKeyID, recipientFingerprints: recipientFingerprints,
                           hiddenRecipientFingerprints: hiddenRecipientFingerprints) { done(($0, $1)) }
        }, reply: { reply($0.0, $0.1) })
    }

    func decryptAndWait(data: Data, reply: (Data?, Data?, Error?) -> Void) {
        waiting({ done in decrypt(data: data) { done(($0, $1, $2)) } }, reply: { reply($0.0, $0.1, $0.2) })
    }

    func lsignKeyAndWait(fingerprint: String, reply: (Error?) -> Void) {
        waiting({ done in lsignKey(fingerprint: fingerprint) { done($0) } }, reply: reply)
    }
}

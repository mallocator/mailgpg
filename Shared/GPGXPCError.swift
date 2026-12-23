// GPGXPCError.swift
// Shared — add to both MailGPG and MailGPGExtension targets

import Foundation

/// The error domain used for all XPC bridge errors.
let GPGXPCErrorDomain = "net.pyxzl.mailgpg.xpc"

/// Typed error codes that cross the XPC boundary.
///
/// XPC only speaks `NSError`, so we represent errors as integer codes
/// in a shared domain. Both sides use `GPGXPCError.make(_:)` to create
/// errors and `GPGXPCError(nsError:)` to read them back.
enum GPGXPCError: Int, Error {
    /// The host app is not running — the user must open MailGPG first.
    case hostAppNotRunning  = 1
    /// GPG binary not found at any known path on this machine.
    case gpgNotFound        = 2
    /// GPG ran but exited with a non-zero status. The error's
    /// `localizedDescription` contains the stderr output.
    case gpgFailed          = 3
    /// The requested key was not found locally or on the keyserver.
    case keyNotFound        = 4
    /// JSON encoding or decoding failed on one side of the bridge.
    case encodingFailed     = 5
    /// The data to import holds no public key.
    case noKey              = 6
    /// The data to import holds a secret key.
    case secretKey          = 7
    /// The data to import holds more than one key.
    case severalKeys        = 8

    /// What the extension tells the user when it cannot reach the helper.
    static let hostAppNotRunningMessage = "The MailGPG helper is not running. Open MailGPG.app once to start it; "
        + "if macOS asks, allow it in System Settings → General → Login Items."

    /// Why MailGPG leaves a key with a secret half alone. Names no gpg command: the key page shows the
    /// fingerprint in groups, and gpg reads each pasted group as a key of its own.
    static let ownKeyNotDeletedMessage = "This is your own key, and MailGPG never deletes a secret key. "
        + "Without it you can't read mail encrypted to it."

    /// Why Fetch Key got no key although it can't say that no keyserver has it. Both follow "Could not fetch the key: ".
    static let keyWithoutUserIDMessage = "a keyserver has it, but without a name or address, so it can't be used."
    static let keyserverUnreachableMessage = "a keyserver could not be reached. Try again later."

    /// Create an `NSError` suitable for sending through XPC.
    static func make(_ code: GPGXPCError, message: String? = nil) -> NSError {
        var info: [String: Any] = [:]
        if let message {
            info[NSLocalizedDescriptionKey] = message
        }
        return NSError(domain: GPGXPCErrorDomain, code: code.rawValue, userInfo: info)
    }

    /// Read an `NSError` that came back through XPC.
    /// Returns `nil` if the error belongs to a different domain.
    init?(nsError: Error) {
        let ns = nsError as NSError
        guard ns.domain == GPGXPCErrorDomain,
              let code = GPGXPCError(rawValue: ns.code) else { return nil }
        self = code
    }
}

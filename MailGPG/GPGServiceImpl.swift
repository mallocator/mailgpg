// GPGServiceImpl.swift
// MailGPG (host app only)

import Foundation
import os

let log = Logger(subsystem: "net.pyxzl.mailgpg", category: "gpg")

/// Implements `GPGXPCProtocol` — the actual GPG operations run here in the
/// unsandboxed host app, which is allowed to spawn subprocesses.
///
/// One instance is created per incoming XPC connection by `GPGServiceListener`.
final class GPGServiceImpl: NSObject, GPGXPCProtocol, Sendable {

    /// When non-nil, all GPG subprocesses run with `GNUPGHOME` set to this path
    /// instead of the user's default `~/.gnupg`. Intended for testing only.
    let gnupgHome: String?

    /// Overrides the stored `protectSubject` preference. Testing only.
    private let protectSubjectOverride: Bool?

    /// Overrides the stored pinned recipient keys. Testing only.
    private let pinnedKeysOverride: [String: String]?

    /// Overrides the stored keyserver list. Testing only.
    private let keyserversOverride: [String]?

    /// What the extension and the weekly key check remember per address.
    let correspondents: CorrespondentStore

    /// The gpg options that ask an address's mail domain for its key. Tests
    /// ask a local keyserver instead: a Web Key Directory needs HTTPS on the
    /// domain itself.
    let mailDomainLookup: [String]

    /// The most bytes one message may decrypt to, its text and attachments
    /// together. A compressed mail of 1 MB can unpack to gigabytes, and the
    /// helper, the extension and Mail each hold all of it in memory. Mail
    /// servers rarely take a message over 150 MB, so real mail stays below.
    static let decryptedSizeLimit = 256 * 1024 * 1024

    /// `decryptedSizeLimit`; tests pass a smaller one.
    private let decryptedSizeLimit: Int

    /// How long, in seconds, a mail domain or keyserver may take to answer.
    /// gpg and dirmngr limit only the connecting, so one that then stays
    /// silent would hold a lookup for good.
    struct NetworkTimeLimits {
        /// One question to one server.
        var request = 10.0
        /// All of a lookup's questions together.
        var lookup = 30.0
    }

    /// Tests pass shorter ones.
    let networkTimeLimits: NetworkTimeLimits

    /// Finds the gpg binary. Tests pass one that finds none.
    private let locateGPG: @Sendable () throws -> String

    init(gnupgHome: String? = nil, protectSubject: Bool? = nil, pinnedKeys: [String: String]? = nil,
         keyservers: [String]? = nil, correspondents: CorrespondentStore = GPGServiceImpl.sharedCorrespondents,
         mailDomainLookup: [String] = ["--auto-key-locate", "clear,nodefault,wkd"],
         decryptedSizeLimit: Int = GPGServiceImpl.decryptedSizeLimit,
         networkTimeLimits: NetworkTimeLimits = NetworkTimeLimits(),
         locateGPG: @escaping @Sendable () throws -> String = GPGLocator.locate) {
        self.gnupgHome = gnupgHome
        self.protectSubjectOverride = protectSubject
        self.pinnedKeysOverride = pinnedKeys
        self.keyserversOverride = keyservers
        self.correspondents = correspondents
        self.mailDomainLookup = mailDomainLookup
        self.decryptedSizeLimit = decryptedSizeLimit
        self.networkTimeLimits = networkTimeLimits
        self.locateGPG = locateGPG
        super.init()
    }

    /// UserDefaults is thread-safe; the SDK does not mark it Sendable.
    nonisolated(unsafe) private static let defaults = UserDefaults(suiteName: "group.net.pyxzl.mailgpg")

    /// One store per process: see `CorrespondentStore`.
    static let sharedCorrespondents = CorrespondentStore(defaults: defaults)

    static func logNSError(_ error: NSError, prefix: StaticString) {
        log.error("\(prefix, privacy: .public) domain=\(error.domain, privacy: .public) code=\(error.code)")
    }

    func validatedKeyIdentifier(_ value: String, fieldName: String, allowShort: Bool = true) throws -> String {
        let allowedLengths: Set<Int> = allowShort ? [8, 16, 40, 64] : [40, 64]
        let isHex = value.unicodeScalars.allSatisfy { scalar in
            (48...57).contains(scalar.value)
                || (65...70).contains(scalar.value)
                || (97...102).contains(scalar.value)
        }
        guard allowedLengths.contains(value.count), isHex else {
            throw GPGXPCError.make(.encodingFailed, message: "Invalid \(fieldName)")
        }
        return value.uppercased()
    }

    /// Whether to move the Subject line inside the encrypted part.
    ///
    /// Off by default and deliberately so: a recipient whose client does not
    /// understand protected headers sees a subject of "..." and no way to know
    /// why. Worth turning on when you know who you write to.
    var protectSubject: Bool {
        protectSubjectOverride ?? (Self.defaults?.bool(forKey: "protectSubject") ?? false)
    }

    /// The fingerprint the extension pinned for this address
    /// (`GPGService.pin(fingerprint:for:)`), if any.
    func pinnedFingerprint(for email: String) -> String? {
        guard let pinnedKeysOverride else { return correspondents.pinnedFingerprint(for: email) }
        return pinnedKeysOverride[email.lowercased()]
    }

    /// Returns the current keyserver list from shared UserDefaults.
    /// The extension seeds the defaults on first launch; empty means the user
    /// removed every server, and no keyserver is asked.
    func currentKeyservers() -> [String] {
        keyserversOverride ?? Self.defaults?.stringArray(forKey: "keyservers") ?? []
    }

    // MARK: - Passphrase prompts

    /// gpg needs a passphrase and was not allowed to ask for it.
    private struct PromptNeeded: Error {}

    /// Runs the decrypts and signatures, without a prompt. XPC delivers a
    /// connection's next call only once the last one returned, so in the call
    /// itself one would hold up all other mail. `verify` stays there: it uses
    /// no secret key, so it never waits for a prompt.
    ///
    /// While a prompt is open, gpg-agent lets a request for another locked key
    /// wait up to 60 s before it refuses. Mail asks for one message at a time,
    /// for up to 60 s, so such requests take one or two of the six places.
    /// More places would cost threads: each call blocks up to four of the pool
    /// that also reads gpg's output (its own and the three in `run`), as do the
    /// four `networkLookups`, and macOS stops adding threads at about 64.
    private static let mailCalls: OperationQueue = {
        let queue = OperationQueue()
        queue.qualityOfService = .userInitiated
        queue.maxConcurrentOperationCount = 6
        return queue
    }()

    /// Runs the calls that can prompt, one at a time: an unanswered prompt then
    /// blocks the threads of one call, however many wait behind it. Side by side
    /// they gain nothing: gpg-agent shows one prompt at a time, and after 60 s
    /// fails those that wait for it. In a row, the next one finds the passphrase
    /// you just entered in the agent's cache.
    private static let promptingCalls: OperationQueue = {
        let queue = OperationQueue()
        queue.qualityOfService = .userInitiated
        queue.maxConcurrentOperationCount = 1
        return queue
    }()

    /// Returns at once and runs `call` without allowing a prompt. If it throws
    /// because it needs one, runs it again, allowed to ask, once no other prompt is open.
    private func answer(_ call: @escaping (_ mayPrompt: Bool) throws(PromptNeeded) -> Void) {
        // Each call uses only its own arguments, and XPC takes a reply on any thread.
        nonisolated(unsafe) let call = call
        Self.mailCalls.addOperation {
            do {
                try call(false)
            } catch {
                self.answerWithPrompt { try? call(true) }
            }
        }
    }

    /// Returns at once and runs `call`, which may prompt, once no other prompt is open.
    func answerWithPrompt(_ call: @escaping () -> Void) {
        nonisolated(unsafe) let call = call
        Self.promptingCalls.addOperation { call() }
    }

    /// `gpgWithStatus` for a command that uses a secret key or a password.
    /// Throws `PromptNeeded` instead of prompting unless `mayPrompt`.
    private func gpgWithSecret(_ args: [String], input: Data, outputLimit: Int = .max, mayPrompt: Bool)
        throws -> (stdout: Data, stderr: String, status: String, exitCode: Int32) {
        let result = try gpgWithStatus((mayPrompt ? [] : ["--pinentry-mode", "error"]) + args,
                                       input: input, outputLimit: outputLimit)
        if !mayPrompt, failedOnSecret(status: result.status) { throw PromptNeeded() }
        return result
    }

    // MARK: - Subprocess helper

    /// Runs the GPG binary with `args`, optionally piping `input` to stdin.
    /// Returns (stdout bytes, stderr string, exit code).
    ///
    /// Why separate stdout and stderr?
    /// - stdout carries the actual output (plaintext, signature, key listings).
    /// - stderr carries human-readable progress and error messages from GPG.
    /// Machine-readable `[GNUPG:]` status lines are NOT read from either
    /// stream — see `gpgWithStatus` for why, and use that when you need them.
    func gpg(_ args: [String], input: Data? = nil, outputLimit: Int = .max, deadline: DispatchTime = .distantFuture)
        throws -> (stdout: Data, stderr: String, exitCode: Int32) {
        // --no-tty: never attempt to open or read from a TTY.
        // Without this a background process with no terminal can hang waiting
        // for input that will never come.
        try run(locateGPG(), args: ["--no-tty"] + args, input: input, outputLimit: outputLimit,
                deadline: deadline)
    }

    /// Runs gpg, or the GnuPG tool at `path`, with its output captured as `gpg` describes.
    /// Stops it and throws once it wrote more than `outputLimit` bytes to stdout. gpg's own
    /// `--max-output` cuts the output off and still reports `DECRYPTION_OKAY`.
    /// Also stops it at `deadline`; then it returns what gpg wrote so far, with a failed exit code.
    func run(_ path: String, args: [String], input: Data? = nil, outputLimit: Int = .max,
             deadline: DispatchTime = .distantFuture)
        throws -> (stdout: Data, stderr: String, exitCode: Int32) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = args

        // Strip the Xcode dylib injection var so GPG doesn't choke on it.
        // Also clear GPG_TTY — we're a GUI app with no terminal; pinentry-mac
        // doesn't need it, and a stale value confuses pinentry-curses.
        var env = ProcessInfo.processInfo.environment
        env.removeValue(forKey: "DYLD_INSERT_LIBRARIES")
        env.removeValue(forKey: "GPG_TTY")
        if let home = gnupgHome { env["GNUPGHOME"] = home }
        process.environment = env

        let outPipe = Pipe()
        let errPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError  = errPipe

        if let input {
            let inPipe = Pipe()
            process.standardInput = inPipe
            try process.run()
            // Write stdin on a background thread to avoid deadlock: if the input
            // is larger than the pipe buffer (~64 KB), the write blocks until GPG
            // consumes some data. GPG in turn may block writing to stdout/stderr
            // once *their* pipe buffers fill. Reading stdout/stderr below on this
            // thread breaks the cycle.
            //
            // GPG can exit without reading its input, e.g. when a recipient
            // key is unusable. Writing on into the closed pipe raised SIGPIPE,
            // which killed this process; with it off the write fails with
            // EPIPE instead, and GPG's exit status says what went wrong.
            let writer = inPipe.fileHandleForWriting
            _ = fcntl(writer.fileDescriptor, F_SETNOSIGPIPE, 1)
            DispatchQueue.global(qos: .userInitiated).async {
                try? writer.write(contentsOf: input)
                try? writer.close()   // signal EOF to GPG
            }
        } else {
            try process.run()
        }

        // Read stdout and stderr concurrently BEFORE waitUntilExit to prevent
        // deadlock. Both pipes have ~64 KB buffers; if either fills, GPG blocks.
        // Reading them sequentially can still deadlock when GPG writes to the
        // pipe we're not currently draining. Reading in parallel avoids this.
        // Each is written by one reader; group.wait() orders the reads after both.
        nonisolated(unsafe) var stdout  = Data()
        nonisolated(unsafe) var errData = Data()
        nonisolated(unsafe) var isTooLarge = false
        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            defer { group.leave() }
            // The pool frees each chunk; without it all stay until the end.
            while autoreleasepool(invoking: {
                let chunk = outPipe.fileHandleForReading.availableData
                isTooLarge = chunk.count > outputLimit - stdout.count
                if !isTooLarge { stdout.append(chunk) }
                return !chunk.isEmpty && !isTooLarge
            }) {}
            if isTooLarge { process.terminate() }
        }
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        if group.wait(timeout: deadline) == .timedOut {
            log.error("run: stopped at its time limit")
            process.terminate()
            group.wait()
        }
        process.waitUntilExit()
        if isTooLarge {
            log.error("run: stopped after more than \(outputLimit) bytes of output")
            throw GPGXPCError.make(.gpgFailed, message: "It is too large to open: unpacked, it is over "
                + "\(decryptedSizeLimit / 1_048_576) MB. Such a message can be an attempt to fill your Mac's memory.")
        }
        return (stdout, String(gpgOutput: errData), process.terminationStatus)
    }

    /// Runs GPG with `[GNUPG:]` status lines written to a private file rather
    /// than mixed into stdout or stderr.
    ///
    /// This matters for correctness, not tidiness. GPG's human-readable output
    /// echoes user ID strings, and user IDs are chosen by whoever created the
    /// key. Scanning stderr for `[GNUPG:] GOODSIG` therefore reads a channel an
    /// attacker can write to: a UID crafted to contain a newline and a forged
    /// status line would be indistinguishable from the real thing. The status
    /// file carries only what GPG itself wrote.
    func gpgWithStatus(_ args: [String], input: Data? = nil, outputLimit: Int = .max,
                       deadline: DispatchTime = .distantFuture)
        throws -> (stdout: Data, stderr: String, status: String, exitCode: Int32) {

        let statusURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("mailgpg-status-\(UUID().uuidString)")
        guard FileManager.default.createFile(
            atPath: statusURL.path,
            contents: nil,
            attributes: [.posixPermissions: 0o600]
        ) else {
            throw GPGXPCError.make(.gpgFailed, message: "Could not create temporary status file")
        }
        defer { try? FileManager.default.removeItem(at: statusURL) }

        let result = try gpg(["--status-file", statusURL.path] + args, input: input, outputLimit: outputLimit,
                             deadline: deadline)
        let status = String(gpgOutput: (try? Data(contentsOf: statusURL)) ?? Data())
        return (result.stdout, result.stderr, status, result.exitCode)
    }

    // MARK: - RFC 2822 / MIME helpers — see GPGServiceImpl+MIME.swift
    // MARK: - Colon-format key parser + GPG status parsers — see GPGServiceImpl+Parsing.swift

    // MARK: - Diagnostics

    func ping(reply: @escaping (String?, Error?) -> Void) {
        do {
            reply(try GPGLocator.version(at: locateGPG()), nil)
        } catch {
            reply(nil, Self.gpgNotFoundError())
        }
    }

    func getSystemStatus(reply: @escaping (Data?, Error?) -> Void) {
        // GPG binary
        let gpgPath    = try? GPGLocator.locate()
        let gpgVersion = gpgPath.flatMap { try? GPGLocator.version(at: $0) }

        // gpg-agent
        let agentRunning = (try? GPGAgent.ensureRunning()) ?? false

        // Pinentry
        let pinentry = GPGAgent.checkPinentry()
        let state: SystemStatus.PinentryState
        var configuredPath: String?
        var availablePath: String?
        switch pinentry {
        case .ok(let path):
            state = .ok
            configuredPath = path
        case .fixable(let path):
            state = .fixable
            availablePath = path
        case .nonMac(let configured, let fix):
            state = .nonMac
            configuredPath = configured
            availablePath = fix
        case .notInstalled:
            state = .notInstalled
        }

        let status = SystemStatus(
            gpgPath: gpgPath,
            gpgVersion: gpgVersion,
            agentRunning: agentRunning,
            pinentryState: state,
            pinentryConfiguredPath: configuredPath,
            pinentryAvailablePath: availablePath,
            helperRegistration: HelperRegistration.state
        )
        do {
            reply(try xpcEncode(status), nil)
        } catch {
            reply(nil, error)
        }
    }

    func fixPinentry(reply: @escaping (Error?) -> Void) {
        guard let path = GPGAgent.availableMacPinentry else {
            reply(GPGXPCError.make(.gpgNotFound,
                message: "No pinentry-mac binary found. Install it via Homebrew: brew install pinentry-mac"))
            return
        }
        do {
            try GPGAgent.configurePinentry(path: path)
            reply(nil)
        } catch {
            reply(error)
        }
    }

    // MARK: - Outgoing

    func sign(data: Data, signerKeyID: String,
              reply: @escaping (Data?, Error?) -> Void) {
        answer { mayPrompt throws(PromptNeeded) in
            try self.sign(data: data, signerKeyID: signerKeyID, mayPrompt: mayPrompt, reply: reply)
        }
    }

    private func sign(data: Data, signerKeyID: String, mayPrompt: Bool,
                      reply: (Data?, Error?) -> Void) throws(PromptNeeded) {
        log.info("sign: dataSize=\(data.count)")
        do {
            // Full fingerprint only. A short key ID is 8 hex digits, which is
            // cheap to collide deliberately, and --local-user resolving to the
            // wrong key would sign mail as somebody else.
            let signerKeyID = try validatedKeyIdentifier(
                signerKeyID, fieldName: "signer key ID", allowShort: false)
            if gnupgHome == nil { try GPGAgent.ensureRunning() }
            let (rawHeaders, body) = splitMessage(data)

            // RFC 3156 §5: the detached signature must cover the complete first
            // MIME body part (Content-Type headers + blank line + body text),
            // not just the raw body text.
            let signedPart = buildSignedPart(rawHeaders: rawHeaders, body: body)
            // RFC 3156 requires signing the canonical CRLF form of the content.
            // Mail.app gives us LF internally, but SMTP transport will convert
            // LF→CRLF. Thunderbird verifies the CRLF bytes it receives, so we
            // must sign the CRLF version. The email is still built with LF (for
            // Mail.app compatibility) — SMTP transport restores the CRLF.
            let signedPartData = normalizeLineEndings(in: signedPart, to: "\r\n")
            log.info("sign: signed part size=\(signedPartData.count) bytes (CRLF canonical), invoking gpg --detach-sign…")
            let (sigData, stderr, status, code) = try gpgWithSecret(
                ["--detach-sign", "--armor", "--batch", "--yes", "--no-textmode",
                 "--local-user", signerKeyID],
                input: signedPartData, mayPrompt: mayPrompt)
            if code == 0 {
                log.info("sign: succeeded, sig size=\(sigData.count) bytes")
                reply(buildSignedMessage(original: data, signedPart: signedPart, signature: sigData,
                                         micalg: try micalg(fromSignStatus: status)), nil)
            } else {
                log.error("sign: gpg failed with exit=\(code)")
                throw GPGXPCError.make(.gpgFailed,
                    message: sendFailure(status: status, stderr: stderr, exitCode: code))
            }
        } catch let needed as PromptNeeded {
            throw needed
        } catch {
            Self.logNSError(error as NSError, prefix: "sign: error")
            reply(nil, error as NSError)
        }
    }

    /// The options `encrypt` and `signAndEncrypt` share. The message goes to
    /// these keys only and keeps its bytes, whatever gpg.conf says.
    private func encryptionOptions(visible: [String], hidden: [String]) -> [String] {
        // --trust-model always: don't prompt about key trust during batch operations.
        // gpg still refuses revoked and expired keys.
        // --no-encrypt-to covers encrypt-to and hidden-encrypt-to, which would
        // add a recipient, name a Bcc one or stop the send over a missing key.
        var options = ["--armor", "--batch", "--yes", "--trust-model", "always",
                       "--no-encrypt-to", "--no-textmode"]
        for fp in visible {
            // Nothing switches encrypt-to-default-key off. gpg takes the first
            // default key whose secret key is here, the command line's before
            // gpg.conf's: the sender's own copy's key, a recipient anyway.
            options += ["--recipient", fp, "--default-key", fp]
        }
        for fp in hidden { options += ["--hidden-recipient", fp] }
        return options
    }

    func encrypt(data: Data, recipientFingerprints: [String],
                 hiddenRecipientFingerprints: [String],
                 reply: @escaping (Data?, Error?) -> Void) {
        do {
            let recipientFingerprints = try recipientFingerprints.map {
                try validatedKeyIdentifier($0, fieldName: "recipient fingerprint", allowShort: false)
            }
            let hiddenRecipientFingerprints = try hiddenRecipientFingerprints.map {
                try validatedKeyIdentifier($0, fieldName: "hidden recipient fingerprint", allowShort: false)
            }
            if gnupgHome == nil { try GPGAgent.ensureRunning() }
            let (rawHeaders, body) = splitMessage(data)
            let innerMIME = buildInnerMIMEEntity(rawHeaders: rawHeaders, body: body)
            let args = ["--encrypt"] + encryptionOptions(
                visible: recipientFingerprints, hidden: hiddenRecipientFingerprints)
            let (encData, stderr, status, code) = try gpgWithStatus(args, input: innerMIME)
            guard code == 0 else {
                log.error("encrypt: gpg failed with exit=\(code)")
                throw GPGXPCError.make(.gpgFailed,
                    message: sendFailure(status: status, stderr: stderr, exitCode: code))
            }
            reply(buildEncryptedMessage(original: data, encrypted: encData), nil)
        } catch {
            reply(nil, error as NSError)
        }
    }

    func signAndEncrypt(data: Data, signerKeyID: String,
                        recipientFingerprints: [String],
                        hiddenRecipientFingerprints: [String],
                        reply: @escaping (Data?, Error?) -> Void) {
        answer { mayPrompt throws(PromptNeeded) in
            try self.signAndEncrypt(data: data, signerKeyID: signerKeyID, recipientFingerprints: recipientFingerprints,
                                    hiddenRecipientFingerprints: hiddenRecipientFingerprints,
                                    mayPrompt: mayPrompt, reply: reply)
        }
    }

    private func signAndEncrypt(data: Data, signerKeyID: String, recipientFingerprints: [String],
                                hiddenRecipientFingerprints: [String], mayPrompt: Bool,
                                reply: (Data?, Error?) -> Void) throws(PromptNeeded) {
        do {
            let signerKeyID = try validatedKeyIdentifier(
                signerKeyID, fieldName: "signer key ID", allowShort: false)
            let recipientFingerprints = try recipientFingerprints.map {
                try validatedKeyIdentifier($0, fieldName: "recipient fingerprint", allowShort: false)
            }
            let hiddenRecipientFingerprints = try hiddenRecipientFingerprints.map {
                try validatedKeyIdentifier($0, fieldName: "hidden recipient fingerprint", allowShort: false)
            }
            if gnupgHome == nil { try GPGAgent.ensureRunning() }
            let (rawHeaders, body) = splitMessage(data)
            let innerMIME = buildInnerMIMEEntity(rawHeaders: rawHeaders, body: body)
            // --sign --encrypt in one pass: the signature is embedded inside
            // the encrypted envelope, so the recipient can verify after decrypting.
            let args = ["--sign", "--encrypt", "--local-user", signerKeyID] + encryptionOptions(
                visible: recipientFingerprints, hidden: hiddenRecipientFingerprints)
            log.info("signAndEncrypt: invoking gpg for \(recipientFingerprints.count) recipient(s), \(hiddenRecipientFingerprints.count) hidden")
            let (encData, stderr, status, code) = try gpgWithSecret(args, input: innerMIME, mayPrompt: mayPrompt)
            guard code == 0 else {
                log.error("signAndEncrypt: gpg failed with exit=\(code)")
                throw GPGXPCError.make(.gpgFailed,
                    message: sendFailure(status: status, stderr: stderr, exitCode: code))
            }
            reply(buildEncryptedMessage(original: data, encrypted: encData), nil)
        } catch let needed as PromptNeeded {
            throw needed
        } catch {
            reply(nil, error as NSError)
        }
    }

    // MARK: - Incoming

    /// Keeps reading mail from looking up a signer's key, or importing the one
    /// a signature carries, where gpg.conf turns either on.
    private static let noAutomaticKeys = ["--no-auto-key-retrieve", "--no-auto-key-import"]

    func decrypt(data: Data,
                 reply: @escaping (Data?, Data?, Error?) -> Void) {
        answer { mayPrompt throws(PromptNeeded) in
            try self.decrypt(data: data, mayPrompt: mayPrompt, reply: reply)
        }
    }

    private func decrypt(data: Data, mayPrompt: Bool,
                         reply: (Data?, Data?, Error?) -> Void) throws(PromptNeeded) {
        do {
            if gnupgHome == nil { try GPGAgent.ensureRunning() }
            let payload = extractPGPPayload(from: data)
            let (plaintext, _, statusText, code) = try gpgWithSecret(
                ["--decrypt", "--batch", "--yes"] + Self.noAutomaticKeys,
                input: payload, outputLimit: decryptedSizeLimit, mayPrompt: mayPrompt)
            // GPG exits non-zero (2) when the embedded signature can't be
            // verified (e.g. sender's public key not in keychain), even though
            // decryption itself succeeded. Treat DECRYPTION_OKAY as the
            // authoritative success indicator and only hard-fail if we got
            // neither that status nor a zero exit.
            let decryptionOkay = hasStatus("DECRYPTION_OKAY", in: statusText)
            // gpg exits 0 on ciphertext cut off in transit, with whatever it
            // got out of it; ENC_TO says there was something to decrypt.
            let readable = try decryptionOkay || (code == 0 && !hasStatus("ENC_TO", in: statusText))
                || (onlySignerKeyIsMissing(status: statusText) && signatureFollowsText(in: payload))
            guard readable else {
                log.error("decrypt: gpg failed with exit=\(code)")
                throw GPGXPCError.make(.gpgFailed, message: decryptionFailure(status: statusText))
            }
            // A signer key missing locally stays missing: looking it up would
            // tell the sender's domain (WKD) or a keyserver when and from where
            // the mail was read. The reader fetches it from the details sheet.
            var status = parseDecryptStatus(status: statusText)
            if status == .plain, try holdsSignature(payload) {
                status = .signatureInvalid(
                    reason: "The signature is damaged or missing, so the message may have been cut off or changed. "
                          + "Ask the sender to send it again.")
            }

            // MEDecodedMessage requires a complete RFC 2822 message (headers + body).
            // GPG only returns the decrypted payload bytes; we must reconstruct
            // the full message from the outer envelope headers.
            let reconstructed = reconstructDecryptedMessage(
                original: data, plaintext: plaintext,
                attachments: try decryptedAttachments(of: data, body: payload, bodyStatus: status,
                                                      sizeLimit: decryptedSizeLimit - plaintext.count, mayPrompt: mayPrompt))
            reply(reconstructed, try xpcEncode(enrichFromKeyring(status)), nil)
        } catch let needed as PromptNeeded {
            throw needed
        } catch is GPGLocatorError {
            reply(nil, nil, Self.gpgNotFoundError())
        } catch {
            reply(nil, nil, error as NSError)
        }
    }

    /// Whether a signed message has its signature after the text, as gpg writes
    /// it. gpg then reports a missing signer key only once it read all the text.
    /// With the signature first (PGP 2.x), it reports the same for a text that
    /// was cut off, so such a message counts as incomplete.
    private func signatureFollowsText(in payload: Data) throws -> Bool {
        try firstSignaturePacket(in: payload)?.hasPrefix(":onepass_sig") == true
    }

    /// gpg's line for the first packet of a message that holds or announces a signature.
    private func firstSignaturePacket(in payload: Data) throws -> String? {
        let packets = try gpgWithStatus(["--list-packets", "--batch"], input: payload).stdout
        return String(gpgOutput: packets).components(separatedBy: "\n")
            .first { $0.hasPrefix(":onepass_sig packet:") || $0.hasPrefix(":signature packet:") }
    }

    /// The attachments of an inline-PGP message that may be shown with its
    /// decrypted text, decrypted. Mail shows them under the text's lock and
    /// signer, so an attachment is kept only when gpg decrypted it and every
    /// signer of the text signed it too: anyone can encrypt an attachment to
    /// us and add it to Alice's message. The others stay in the raw source.
    /// When the text's signer key is missing, an attachment signed by the same
    /// missing key ID is kept under that status (owner 2026-11-16, MGP-31).
    /// Anyone can claim that key ID in an unchecked signature, so the
    /// attachment is as unverified as the text; once the key is fetched the
    /// text is `.encrypted` and the fingerprint rule drops a forged one.
    /// The same goes for a signature gpg can't check: the attachment is kept
    /// when it has one from the same key ID that fails for the same reason.
    /// Throws when the attachments, also those left out, decrypt to more than
    /// `sizeLimit` bytes together.
    private func decryptedAttachments(of data: Data, body: Data,
                                      bodyStatus: SecurityStatus, sizeLimit: Int,
                                      mayPrompt: Bool) throws -> [(filename: String, data: Data)] {
        let signedLikeTheText: (SecurityStatus) -> Bool
        switch bodyStatus {
        case .encrypted(let bodySigners):
            let required = Set(bodySigners.map(\.fingerprint))
            signedLikeTheText = { status in
                guard case .encrypted(let signers) = status else { return false }
                return required.isSubset(of: Set(signers.map(\.fingerprint)))
            }
        case .keyNotFound(let missingKeyID, _) where missingKeyID != "unknown":
            signedLikeTheText = { status in
                guard case .keyNotFound(let keyID, _) = status else { return false }
                return keyID.caseInsensitiveCompare(missingKeyID) == .orderedSame
            }
        case .signatureUnsupported:
            signedLikeTheText = { $0 == bodyStatus }
        default:
            return []
        }
        var kept: [(filename: String, data: Data)] = []
        var remaining = sizeLimit
        for attachment in encryptedAttachments(in: data, excluding: body) {
            let (plaintext, _, statusText, _) = try gpgWithSecret(
                ["--decrypt", "--batch", "--yes"] + Self.noAutomaticKeys,
                input: attachment.payload, outputLimit: remaining, mayPrompt: mayPrompt)
            remaining -= plaintext.count
            // DECRYPTION_OKAY, not the exit code: gpg exits 2 on a missing
            // signer key, and 0 on a signed literal that was never encrypted.
            guard hasStatus("DECRYPTION_OKAY", in: statusText),
                  signedLikeTheText(parseDecryptStatus(status: statusText)) else {
                log.info("decrypt: left out an attachment not encrypted and signed like the text")
                continue
            }
            kept.append((attachment.filename, plaintext))
        }
        return kept
    }

    /// Whether a message that is not encrypted was signed. With its end cut off
    /// inside or right before the signature, gpg exits 0 and reports no
    /// signature at all, only sometimes `NODATA`. The packet that announces the
    /// signature comes before the text and is still there.
    private func holdsSignature(_ payload: Data) throws -> Bool {
        try firstSignaturePacket(in: payload) != nil
    }

    private static func gpgNotFoundError() -> NSError {
        GPGXPCError.make(.gpgNotFound, message: GPGXPCError.gpgNotFoundMessage)
    }

    /// Replies with an error only when the signature could not be checked; one
    /// gpg rejects is a status.
    func verify(data: Data, signature: Data,
                reply: @escaping (Data?, Error?) -> Void) {
        _ = try? GPGAgent.ensureRunning()
        // Keep only the detached signature on disk; stream the signed data via stdin.
        let tmp     = FileManager.default.temporaryDirectory
        let sigURL  = tmp.appendingPathComponent(UUID().uuidString + ".asc")
        defer {
            try? FileManager.default.removeItem(at: sigURL)
        }
        do {
            guard FileManager.default.createFile(
                atPath: sigURL.path,
                contents: signature,
                attributes: [.posixPermissions: 0o600]
            ) else {
                throw GPGXPCError.make(.gpgFailed, message: "Could not create temporary signature file")
            }

            let (_, _, statusText, _) = try gpgWithStatus(
                ["--verify", "--batch"] + Self.noAutomaticKeys + [sigURL.path, "-"],
                input: data)
            if let reason = verificationFailure(status: statusText) {
                log.error("verify: gpg stopped before checking the signature")
                throw GPGXPCError.make(.gpgFailed, message: reason)
            }
            let status = enrichFromKeyring(parseVerifyStatus(status: statusText))
            reply(try xpcEncode(status), nil)
        } catch is GPGLocatorError {
            reply(nil, Self.gpgNotFoundError())
        } catch {
            reply(nil, GPGXPCError.make(.gpgFailed, message: error.localizedDescription))
        }
    }

    // MARK: - Key management — see GPGServiceImpl+KeyManagement.swift

}

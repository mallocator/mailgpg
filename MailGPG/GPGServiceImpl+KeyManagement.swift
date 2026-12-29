// GPGServiceImpl+KeyManagement.swift
// MailGPG (host app only)

import Foundation
import os

extension GPGXPCError {
    /// Why Fetch Key got no key although it can't say that no keyserver has it. Both follow "Could not fetch the key: ".
    static let keyWithoutUserIDMessage = "a keyserver has it, but without a name or address, so it can't be used."
    static let keyserverUnreachableMessage = "a keyserver could not be reached. Try again later."
}

extension GPGServiceImpl {

    // MARK: - Key management

    /// Runs the calls that ask a server. XPC delivers a connection's next call
    /// only once the last one returned, so opening mail would wait for a slow
    /// keyserver. Each lookup blocks threads of the pool that also reads gpg's
    /// output for a decrypt, hence the limit.
    private static let networkLookups: OperationQueue = {
        let queue = OperationQueue()
        queue.qualityOfService = .userInitiated
        queue.maxConcurrentOperationCount = 4
        return queue
    }()

    func lookupKey(email: String,
                   reply: @escaping (Data?, Bool, Error?) -> Void) {
        // XPC takes a reply on any thread.
        nonisolated(unsafe) let reply = reply
        Self.networkLookups.addOperation { [self] in
            do {
                var changed = false
                let found = try resolveKey(email: email, forEncryption: true) { changed = true }
                if let key = try found ?? revokedPinnedKey(for: email) {
                    reply(try xpcEncode(key), changed, nil)
                } else {
                    reply(nil, changed, nil)
                }
            } catch {
                reply(nil, false, GPGXPCError.make(.gpgFailed, message: error.localizedDescription))
            }
        }
    }

    func fetchKey(keyID: String,
                  reply: @escaping (Data?, Error?) -> Void) {
        // XPC takes a reply on any thread.
        nonisolated(unsafe) let reply = reply
        Self.networkLookups.addOperation { [self] in
            do {
                let keyID = try validatedKeyIdentifier(keyID, fieldName: "key ID")
                if let key = try receiveKey(keyID) {
                    reply(try xpcEncode(key), nil)
                } else {
                    reply(nil, nil)
                }
            } catch {
                reply(nil, error as NSError)
            }
        }
    }

    /// When to stop asking one server, at the latest at the whole lookup's deadline.
    func requestDeadline(within lookup: DispatchTime = .distantFuture) -> DispatchTime {
        min(.now() + networkTimeLimits.request, lookup)
    }

    /// Resolve a key by email address.
    ///
    /// Lookup order:
    ///   1. Local keyring by email (fast, no network)
    ///   2. Web Key Directory by email
    ///   3. Each configured keyserver by email
    ///
    /// Steps 2 and 3 use `--locate-external-keys` with `nodefault`: otherwise
    /// gpg answers from the keyring with the expired key step 1 rejected, and
    /// asks nobody for the renewed one.
    /// Returns the best usable key found, or `nil` if none was found. A server
    /// that doesn't answer within `networkTimeLimits` counts as having none.
    /// Keys are auto-imported by GPG on steps 2 and 3. `forEncryption` skips keys
    /// without a usable encryption subkey in the lookups by address. `onImport`
    /// runs when gpg added or updated a key, also one not usable here.
    func resolveKey(email: String, forEncryption: Bool = false, onImport: () -> Void = {}) throws -> KeyInfo? {
        let keyservers = currentKeyservers()

        /// The keys gpg found and imported.
        func locate(_ args: [String], before deadline: DispatchTime) throws -> [KeyInfo] {
            let (out, _, status, code) = try gpgWithStatus(args, deadline: requestDeadline(within: deadline))
            if importChangedKeyring(status: status) { onImport() }
            guard code == 0 || hasStatus("IMPORT_OK", in: status) else { return [] }
            return parseColonOutput(String(gpgOutput: out), wantSecretKeys: false)
        }

        // gpg reads options after operands too, so an address from a mail
        // header such as `--log-file=/path/x@y` would set an option. `--`
        // ends the options; no real address starts with a dash.
        if !email.hasPrefix("-") {
            let pinned = pinnedFingerprint(for: email)

            // ── Step 1: local keyring by email ───────────────────────────
            // --with-sig-check shows, checked, the signatures that mark a key
            // you verified (`KeyInfo.locallyVerified`).
            let (localOut, localErr, localStatus, localCode) = try gpgWithStatus(
                ["--list-keys", "--with-colons", "--fixed-list-mode", "--with-sig-check", "--", email])
            if localCode != 0, !searchedKeyring(status: localStatus) {
                throw GPGXPCError.make(.gpgFailed, message: keyringFailure(status: localStatus, stderr: localErr))
            }
            let local = parseColonOutput(String(gpgOutput: localOut), wantSecretKeys: false,
                                         ownKeyIDs: ownKeyIDs())
            // The mail domain published this key instead of the pinned one
            // (`updateCorrespondentKeys`). It wins over the pinned one, so
            // the caller's pin check stops the send until you verify it.
            let replacement = correspondents.replacementKey(for: email)
            if let key = usableKey(for: email, in: local.filter { $0.fingerprint == replacement },
                                   forEncryption: forEncryption), key.isUsable() {
                return key
            }
            if let key = usableKey(for: email, in: local, forEncryption: forEncryption, pinned: pinned) {
                return key
            }

            // ── Step 2: Web Key Directory, on its own ─────────────────────
            // Run separately from the keyservers rather than as one combined
            // --auto-key-locate list, so the caller can tell WKD apart. A WKD
            // hit says the recipient's own mail domain publishes this key for
            // this address right now; a keyserver hit says only that somebody
            // uploaded it at some point.
            let deadline = DispatchTime.now() + networkTimeLimits.lookup
            let published = try locate(mailDomainLookup + [
                "--no-auto-check-trustdb",
                "--with-colons", "--fixed-list-mode",
                "--locate-external-keys", "--", email
            ], before: deadline)
            if var key = usableKey(for: email, in: published, forEncryption: forEncryption, pinned: pinned) {
                key.viaWKD = true
                log.info("resolveKey: found via WKD")
                return key
            }

            // ── Step 3: keyservers by email ───────────────────────────────
            // --no-auto-check-trustdb: skip trust-DB rebuild (~1 s saved).
            for ks in keyservers where .now() < deadline {
                let found = try locate([
                    "--keyserver", ks,
                    "--auto-key-locate", "clear,nodefault,keyserver",
                    "--no-auto-check-trustdb",
                    "--with-colons", "--fixed-list-mode",
                    "--locate-external-keys", "--", email
                ], before: deadline)
                if let key = usableKey(for: email, in: found, forEncryption: forEncryption, pinned: pinned) {
                    return key
                }
            }
        }

        return nil
    }

    /// Imports the key with `keyID` from the first keyserver with a usable copy.
    /// Returns nil only when every keyserver answered that it has no such key.
    private func receiveKey(_ keyID: String) throws -> KeyInfo? {
        var failures: Set<ReceiveFailure> = []
        let deadline = DispatchTime.now() + networkTimeLimits.lookup
        for keyserver in currentKeyservers() {
            guard .now() < deadline else {
                failures.insert(.unreachable)
                break
            }
            let (_, _, status, code) = try gpgWithStatus(
                ["--keyserver", keyserver, "--recv-keys", keyID], deadline: requestDeadline(within: deadline))
            guard code == 0 || hasStatus("IMPORT_OK", in: status) else {
                failures.insert(receiveFailure(in: status))
                continue
            }
            log.info("receiveKey: recv-keys succeeded on configured keyserver")
            // --recv-keys prints no key listing.
            let (listOut, _, _) = try gpg(["--list-keys", "--with-colons", "--fixed-list-mode", keyID])
            return parseColonOutput(String(gpgOutput: listOut), wantSecretKeys: false).first
        }
        if failures.contains(.withoutUserID) {
            throw GPGXPCError.make(.keyNotFound, message: GPGXPCError.keyWithoutUserIDMessage)
        }
        if failures.contains(.unreachable) {
            throw GPGXPCError.make(.gpgFailed, message: GPGXPCError.keyserverUnreachableMessage)
        }
        return nil
    }

    private enum ReceiveFailure { case withoutUserID, unreachable, notFound }

    /// Why a failed `--recv-keys` brought no key, from its status lines.
    private func receiveFailure(in status: String) -> ReceiveFailure {
        for line in status.components(separatedBy: "\n") {
            let fields = line.split(separator: " ")
            switch statusKeyword(of: line) {
            case "IMPORT_RES" where fields.count > 2 && fields[2] != "0":
                // A key came, but gpg took none: it imports no key without a user ID.
                return .withoutUserID
            case "FAILURE" where fields.count > 3 && fields[2] == "recv-keys":
                // The low 16 bits are the error, the rest names the program. 58 is GPG_ERR_NO_DATA:
                // dirmngr's answer to a 404, and to any other HTTP error, which gpg doesn't tell apart.
                if let error = UInt32(fields[3]), error & 0xFFFF == 58 { return .notFound }
            default:
                continue
            }
        }
        // No connection, or an answer that is no key, such as a hotel's login page.
        return .unreachable
    }

    /// The key for `email` out of a gpg listing searched by that address.
    ///
    /// gpg matches a bare address as a substring of the user ID, so the
    /// listing for bob@example.com also holds `Mallory <notbob@example.com>`.
    /// Only a key carrying the address itself as a live user ID qualifies —
    /// primary or not — and an unexpired one wins over an expired one. For
    /// encryption, only a key that can still encrypt qualifies. Among those,
    /// the `pinned` fingerprint wins, then a key whose user ID for the address
    /// is verified, over keys listed before them.
    func usableKey(for email: String, in keys: [KeyInfo], forEncryption: Bool = false,
                   pinned: String? = nil) -> KeyInfo? {
        let wanted = email.lowercased()
        let carrying = keys.filter {
            !$0.isRevoked && $0.emails.contains(wanted) && (!forEncryption || $0.canEncrypt)
        }
        let unexpired = carrying.filter { $0.isUsable() }
        return KeyInfo.preferring(pinned, for: wanted, in: unexpired.isEmpty ? carrying : unexpired)
    }

    /// Every key gpg lists. It can list them and still exit with an error, such
    /// as for a second keyring it can't open; without any, the error counts.
    private func listKeys(_ command: [String], secret: Bool) throws -> [KeyInfo] {
        let (out, stderr, status, code) = try gpgWithStatus(["--with-colons", "--fixed-list-mode"] + command)
        let keys = parseColonOutput(String(gpgOutput: out), wantSecretKeys: secret,
                                    ownKeyIDs: secret ? [] : ownKeyIDs())
        guard code == 0 || !keys.isEmpty else {
            throw GPGXPCError.make(.gpgFailed, message: keyringFailure(status: status, stderr: stderr))
        }
        return keys
    }

    func listSecretKeys(reply: @escaping (Data?, Error?) -> Void) {
        do {
            let keys = try listKeys(["--list-secret-keys"], secret: true)
            log.info("listSecretKeys: found \(keys.count) key(s)")
            reply(try xpcEncode(keys), nil)
        } catch {
            Self.logNSError(error as NSError, prefix: "listSecretKeys: error")
            reply(nil, GPGXPCError.make(.gpgFailed, message: error.localizedDescription))
        }
    }

    func listPublicKeys(reply: @escaping (Data?, Error?) -> Void) {
        do {
            let keys = try listKeys(["--list-keys", "--with-sig-check"], secret: false)
            log.info("listPublicKeys: found \(keys.count) key(s)")
            reply(try xpcEncode(keys), nil)
        } catch {
            Self.logNSError(error as NSError, prefix: "listPublicKeys: error")
            reply(nil, GPGXPCError.make(.gpgFailed, message: error.localizedDescription))
        }
    }

    func deleteKey(fingerprint: String,
                   reply: @escaping (Error?) -> Void) {
        do {
            let fingerprint = try validatedKeyIdentifier(fingerprint, fieldName: "fingerprint", allowShort: false)
            let (_, stderr, status, code) = try gpgWithStatus(["--batch", "--yes", "--delete-keys", fingerprint])
            // gpg can delete the key and still exit with an error, as in `listKeys`.
            let isDeleted = try code == 0 || !hasStatus("DELETE_PROBLEM", in: status) && isMissing(fingerprint)
            guard isDeleted else {
                // DELETE_PROBLEM 2: gpg refuses while the secret key is here. Its stderr is translated.
                if status.contains("[GNUPG:] DELETE_PROBLEM 2") {
                    throw GPGXPCError.make(.gpgFailed, message: GPGXPCError.ownKeyNotDeletedMessage)
                }
                throw GPGXPCError.make(.gpgFailed,
                    message: "gpg delete-keys failed: \(stderr)")
            }
            log.info("deleteKey: deleted key")
            reply(nil)
        } catch {
            Self.logNSError(error as NSError, prefix: "deleteKey: error")
            reply(error as NSError)
        }
    }

    /// Whether gpg searched the keyring and has no such key.
    private func isMissing(_ fingerprint: String) throws -> Bool {
        let (out, _, status, _) = try gpgWithStatus(["--list-keys", "--with-colons", fingerprint])
        return !String(gpgOutput: out).split(separator: "\n").contains { $0.hasPrefix("pub:") }
            && searchedKeyring(status: status)
    }

    func setTrust(fingerprint: String,
                  level: String,
                  reply: @escaping (Error?) -> Void) {
        guard let trustLevel = TrustLevel(rawValue: level) else {
            reply(GPGXPCError.make(.encodingFailed,
                message: "Unknown trust level: \(level)"))
            return
        }
        do {
            let fingerprint = try validatedKeyIdentifier(fingerprint, fieldName: "fingerprint", allowShort: false)
            // --import-ownertrust reads "<fingerprint>:<numeric value>:\n" lines.
            // Writing to a temp file is more reliable than stdin when GPG runs
            // non-interactively (some builds ignore stdin with --no-tty).
            let ownertrustLine = "\(fingerprint):\(trustLevel.gpgOwntrustValue):\n"
            let tmpURL = URL(fileURLWithPath: NSTemporaryDirectory())
                .appendingPathComponent("mailgpg-ownertrust-\(UUID().uuidString).txt")
            try ownertrustLine.write(to: tmpURL, atomically: true, encoding: .utf8)
            defer { try? FileManager.default.removeItem(at: tmpURL) }

            let (_, importStderr, importCode) = try gpg(
                ["--batch", "--import-ownertrust", tmpURL.path])
            log.info("setTrust import: code=\(importCode)")
            // gpg can set it and still exit with an error, as in `listKeys`.
            let isSet = try importCode == 0 || localKeys([fingerprint]).first?.trustLevel == trustLevel
            guard isSet else {
                throw GPGXPCError.make(.gpgFailed,
                    message: "gpg import-ownertrust failed (code \(importCode)): \(importStderr)")
            }

            // Recompute the trust database so that --list-keys reflects the
            // new ownertrust immediately (without this, 'gpg -k' still shows the
            // old calculated validity until GPG decides to rebuild on its own).
            let (_, _, checkCode) = try gpg(["--batch", "--check-trustdb"])
            if checkCode != 0 {
                log.warning("setTrust check-trustdb: code=\(checkCode)")
            }

            log.info("setTrust: updated key trust to \(level, privacy: .public)")
            reply(nil)
        } catch {
            Self.logNSError(error as NSError, prefix: "setTrust: error")
            reply(error as NSError)
        }
    }

    /// Key IDs of your own primary keys. Their exportable certifications are
    /// your own verification too, and `--quick-lsign-key` adds no local
    /// signature next to one. Keys listed despite an error count, as in `listKeys`.
    func ownKeyIDs() -> Set<String> {
        guard let (out, _, _) = try? gpg(["--list-secret-keys", "--with-colons", "--fixed-list-mode"])
        else { return [] }
        return Set(String(gpgOutput: out).components(separatedBy: "\n").compactMap { line in
            let f = line.components(separatedBy: ":")
            return f.first == "sec" && f.count > 4 ? f[4] : nil
        })
    }

    func lsignKey(fingerprint: String, reply: @escaping (Error?) -> Void) {
        answerWithPrompt { self.lsignKeyNow(fingerprint: fingerprint, reply: reply) }
    }

    private func lsignKeyNow(fingerprint: String, reply: (Error?) -> Void) {
        do {
            let fingerprint = try validatedKeyIdentifier(fingerprint, fieldName: "fingerprint", allowShort: false)
            // --lsign-key asks which user IDs to sign once some already are, which
            // batch mode can't answer; --quick-lsign-key signs every unsigned one.
            let (_, stderr, status, code) = try gpgWithStatus(["--batch", "--quick-lsign-key", fingerprint])
            let key = try listKeys(["--list-keys", "--with-sig-check", fingerprint], secret: false).first
            // gpg signs no expired key, yet exits 0.
            if let key, !key.isRevoked, !key.isUsable() {
                throw GPGXPCError.make(
                    .gpgFailed, message: "this key has expired. Get the renewed key from its owner, then verify it.")
            }
            // gpg can sign and still exit with an error, as in `listKeys`. Then only a signature
            // on every address counts; a key without addresses stays an error.
            let isSigned = code == 0 || key?.isVerified == true
            guard isSigned else {
                throw GPGXPCError.make(.gpgFailed, message: verificationFailure(status: status, stderr: stderr))
            }
            _ = try? gpg(["--batch", "--check-trustdb"])
            log.info("lsignKey: locally signed key")
            reply(nil)
        } catch {
            Self.logNSError(error as NSError, prefix: "lsignKey: error")
            reply(error as NSError)
        }
    }

    func previewKey(keyData: Data, reply: @escaping (Data?, Error?) -> Void) {
        do {
            let key = try singlePublicKey(in: keyData)
            let known = try listKeys(["--list-keys"], secret: false)
            let others = known.filter { $0.fingerprint != key.fingerprint }.flatMap { other in
                // `emails` is empty once every user ID expired or was revoked; `email` still names one.
                key.addresses.filter { address in
                    !address.contains("\u{FFFD}")
                        && (other.emails + [other.email.lowercased()]).contains(address.lowercased())
                }
                .map { KeyImportPreview.OtherKey(keyID: other.keyID, address: $0) }
            }
            reply(try xpcEncode(KeyImportPreview(
                key: key,
                isUpdate: known.contains { $0.fingerprint == key.fingerprint },
                otherKeys: others)), nil)
        } catch {
            reply(nil, error as NSError)
        }
    }

    func importKey(keyData: Data, fingerprint: String, reply: @escaping (Data?, Error?) -> Void) {
        do {
            guard try singlePublicKey(in: keyData).fingerprint == fingerprint else {
                throw GPGXPCError.make(.gpgFailed, message: "This is not the key that was shown.")
            }
            importKeys(keyData: keyData) { key, _, error in reply(key, error) }
        } catch {
            reply(nil, error as NSError)
        }
    }

    /// The one public key in `keyData`, with the addresses gpg would import:
    /// it leaves out user IDs the key didn't sign itself.
    private func singlePublicKey(in keyData: Data) throws -> KeyInfo {
        let (out, _, _) = try gpg(
            ["--batch", "--show-keys", "--with-colons", "--fixed-list-mode"], input: keyData)
        let listing = String(gpgOutput: out)
        try checkSinglePublicKey(listing)
        guard let key = parseColonOutput(listing, wantSecretKeys: false).first else {
            throw GPGXPCError.make(.noKey, message: "The key has no user ID")
        }
        return key
    }

    /// Export a public key in binary form for Autocrypt `keydata`.
    /// --no-armor because an `armor` in gpg.conf would turn it into ASCII.
    /// --export-options export-minimal strips third-party signatures, which
    /// keeps the header small and avoids republishing other people's
    /// certifications through your mail. The filter keeps the user ID for
    /// `addr` alone, so a mail doesn't name the user's other accounts.
    func exportAutocryptKey(fingerprint: String, addr: String,
                            reply: @escaping (Data?, Error?) -> Void) {
        do {
            let fingerprint = try validatedKeyIdentifier(
                fingerprint, fieldName: "fingerprint", allowShort: false)
            let addr = try validatedAutocryptAddress(addr)
            let (out, stderr, status, code) = try gpgWithStatus(
                ["--no-armor", "--export", "--export-options", "export-minimal",
                 "--export-filter", "keep-uid=mbox = \(addr)", fingerprint])
            guard code == 0 || hasStatus("EXPORTED", in: status), !out.isEmpty else {
                throw GPGXPCError.make(.gpgFailed, message: "gpg export failed: \(stderr)")
            }
            // When no user ID matches, gpg still succeeds and writes the key
            // without any; a revoked one matches too.
            let (shown, _, _) = try gpg(["--batch", "--show-keys", "--with-colons"], input: out)
            guard parseColonOutput(String(gpgOutput: shown), wantSecretKeys: false)
                .contains(where: { $0.emails.contains(addr) }) else {
                throw GPGXPCError.make(.keyNotFound, message: "The key has no user ID for this address")
            }
            reply(out, nil)
        } catch {
            reply(nil, error as NSError)
        }
    }

    /// Import an Autocrypt key, keeping only the user ID for `addr`.
    ///
    /// A plain import of the header would take whatever it carries: several
    /// keys, user IDs for other people, even unprotected secret keys, which
    /// `--import --batch` takes without a prompt. A secret key with the user's
    /// own address would become the signing key and a recipient of every Sent
    /// copy; a user ID for someone else would let the sender sign as them.
    func importAutocryptKey(keyData: Data, addr: String,
                            reply: @escaping (Data?, Bool, Error?) -> Void) {
        do {
            let addr = try validatedAutocryptAddress(addr)
            let (shown, showErr, showCode) = try gpg(
                ["--batch", "--show-keys", "--with-colons"], input: keyData)
            // gpg can show the key and still exit with an error, as in `listKeys`.
            guard showCode == 0 || !shown.isEmpty else {
                throw GPGXPCError.make(.gpgFailed, message: "gpg show-keys failed: \(showErr)")
            }
            try checkSinglePublicKey(String(gpgOutput: shown))
            importKeys(keyData: keyData,
                       extraArgs: ["--import-filter", "keep-uid=mbox = \(addr)"],
                       reply: reply)
        } catch {
            reply(nil, false, error as NSError)
        }
    }

    /// The address goes into a gpg filter expression, so it must not carry
    /// whitespace or the characters that expression syntax gives meaning to.
    func validatedAutocryptAddress(_ addr: String) throws -> String {
        let forbidden = Set("\"&|\\".unicodeScalars)
        let valid = addr.contains("@") && addr.unicodeScalars.allSatisfy {
            $0.value > 0x20 && $0.value != 0x7F && !forbidden.contains($0)
        }
        guard valid else {
            throw GPGXPCError.make(.encodingFailed, message: "Invalid Autocrypt address")
        }
        return addr.lowercased()
    }

    /// Accept a `--show-keys --with-colons` listing only when it holds exactly
    /// one key and that key is public. A revocation on its own (`rvs`) can be
    /// for any key in the keyring, so it counts as another one.
    func checkSinglePublicKey(_ listing: String) throws {
        let records = listing.split(separator: "\n").map { $0.prefix { $0 != ":" } }
        guard !records.contains("sec"), !records.contains("ssb") else {
            throw GPGXPCError.make(.secretKey, message: "The data holds a secret key")
        }
        let keys = records.count { $0 == "pub" }
        guard keys > 0 else {
            throw GPGXPCError.make(.noKey, message: "The data holds no public key")
        }
        guard keys == 1, !records.contains("rvs") else {
            throw GPGXPCError.make(.severalKeys, message: "The data holds more than one key")
        }
    }

    private func importKeys(keyData: Data, extraArgs: [String] = [],
                            reply: @escaping (Data?, Bool, Error?) -> Void) {
        do {
            let (_, stderr, statusText, code) = try gpgWithStatus(
                ["--import", "--batch", "--yes"] + extraArgs,
                input: keyData)
            guard code == 0 || hasStatus("IMPORT_OK", in: statusText) else {
                throw GPGXPCError.make(.gpgFailed, message: "gpg import failed: \(stderr)")
            }
            guard let fingerprint = parseImportedFingerprint(from: statusText) else {
                throw GPGXPCError.make(.encodingFailed,
                    message: "Could not determine imported key fingerprint")
            }
            let validatedFingerprint = try validatedKeyIdentifier(
                fingerprint,
                fieldName: "imported fingerprint",
                allowShort: false)
            // Fetch full KeyInfo for the freshly-imported key.
            let (listOut, _, _) = try gpg(
                ["--list-keys", "--with-colons", "--fixed-list-mode", validatedFingerprint])
            let keys = parseColonOutput(String(gpgOutput: listOut),
                                        wantSecretKeys: false)
            guard let key = keys.first else {
                throw GPGXPCError.make(.keyNotFound, message: "Imported key not found in keyring")
            }
            reply(try xpcEncode(key), importChangedKeyring(status: statusText), nil)
        } catch {
            reply(nil, false, error as NSError)
        }
    }
}

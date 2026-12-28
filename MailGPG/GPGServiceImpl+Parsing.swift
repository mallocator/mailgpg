// GPGServiceImpl+Parsing.swift
// MailGPG (host app only)

import Foundation

extension GPGServiceImpl {

    // MARK: - Colon-format key parser

    /// Parse the output of `gpg --with-colons [--list-keys | --list-secret-keys]`
    /// into an array of `KeyInfo` values.
    ///
    /// GPG's colon format (documented in `doc/DETAILS` in the GPG source):
    ///   type:validity:keylen:algo:keyid:created:expires:...:uid-or-fingerprint:
    ///
    /// Record types we care about:
    ///   sec / pub  — primary key line (starts a new key block)
    ///   fpr        — fingerprint (field 9)
    ///   uid        — user-id "Name (comment) <email>" (field 9)
    ///   sig / rev  — with `--with-sig-check`: a certification of the user ID
    ///                above it or its revocation, counted only when gpg checked
    ///                it good (field 2 `!`); class (field 11) ending in `l` is
    ///                a local signature, `x` an exportable one that counts
    ///                only when one of `ownKeyIDs` made it
    ///   ssb        — a subkey with its secret half: with `sec`, says whether
    ///                the key can sign, and decrypt what is encrypted to it
    ///   uat        — a photo ID: its certifications are not the uid's
    ///
    /// A public listing has no secret keys in it: `hasSecretKey` is then true for the keys in `ownKeyIDs`.
    func parseColonOutput(_ output: String, wantSecretKeys: Bool, ownKeyIDs: Set<String> = []) -> [KeyInfo] {
        var results: [KeyInfo] = []

        // Per-key accumulator. One KeyInfo is emitted per key, not per user ID:
        // several entries sharing a fingerprint would collide as Identifiable
        // rows in the key lists, and the addresses belong to one key anyway.
        var inKey = false
        var fingerprint = ""
        var keyID       = ""
        var validity    = ""   // field[1] on the pub/sec record
        var ownertrust  = ""   // field[8]: explicitly-set owner trust
        var expiry      = ""
        var created     = ""
        var capabilities = ""  // field[11]: capitals are what the whole key can still do, `D` a disabled key
        var signingParts: [KeyInfo.Signing] = []  // one for each part made for signing
        // What gpg encrypts to: the newest usable encryption subkey, else the primary.
        var encryptionPart: (isPrimary: Bool, created: Double, hasSecret: Bool)?
        var uids: [(name: String, email: String, revoked: Bool, expired: Bool, validity: TrustLevel)] = []
        // Issuers of your own certifications on each user ID, by index in `uids`.
        var localSigners: [Int: Set<String>] = [:]
        var inUID = false     // sig records certify the uid above them, not a subkey

        func level(_ raw: String) -> TrustLevel {
            raw == "n" ? .none : TrustLevel(rawValue: raw) ?? .unknown
        }

        /// The address a user ID can be matched by. None when gpg wrote bytes
        /// that are not UTF-8: each reads as U+FFFD, so two different
        /// addresses would look the same.
        func matchable(_ email: String) -> String? {
            email.isEmpty || email.contains("\u{FFFD}") ? nil : email.lowercased()
        }

        /// Records whether the `sec` or `ssb` record `f` can sign. Lowercase
        /// capabilities are that part's own; field 15 is `#` when its secret
        /// half is not here. gpg signs with any part that can.
        func addSigningPart(_ f: [String]) {
            guard f.count > 11, f[11].contains("s") else { return }
            if f.count > 14, f[14] == "#" {
                signingParts.append(.missing)
            } else {
                signingParts.append(f[1] == "e" ? .expired : f[1] == "r" ? .missing : .available)
            }
        }

        /// Records the `sec` or `ssb` record `f` when gpg would encrypt to it
        /// rather than to the parts before it (`finish_lookup` in its getkey.c):
        /// of two made in the same second the first, never one dated ahead.
        /// gpg doesn't look whether the secret half is here.
        func addEncryptionPart(_ f: [String]) {
            guard f.count > 11, f[11].contains("e"), !["r", "e", "i"].contains(f[1]),
                  let created = Double(f[5]), created <= Date().timeIntervalSince1970 else { return }
            if let part = encryptionPart, !part.isPrimary, part.created >= created { return }
            encryptionPart = (f[0].hasPrefix("sec"), created, f.count <= 14 || f[14] != "#")
        }

        func flush() {
            guard inKey, !fingerprint.isEmpty, !uids.isEmpty else { return }
            let live = uids.filter { !$0.revoked && !$0.expired }
            let unrevoked = uids.filter { !$0.revoked }
            var addresses: [String] = []
            for uid in unrevoked.isEmpty ? uids : unrevoked
            where !uid.email.isEmpty && !addresses.contains(uid.email) {
                addresses.append(uid.email)
            }
            // Display the first listed user ID even if every one is revoked, so
            // the key is still recognisable in the key list.
            let display = live.first ?? uids[0]
            let expiryDate:  Date? = Double(expiry).map  { Date(timeIntervalSince1970: $0) }
            let createdDate: Date? = Double(created).map { Date(timeIntervalSince1970: $0) }
            // Two user IDs can carry one address; the better verified one counts.
            let addressValidity = Dictionary(
                live.compactMap { uid in matchable(uid.email).map { ($0, uid.validity) } },
                uniquingKeysWith: max)
            results.append(KeyInfo(
                fingerprint: fingerprint,
                keyID:       fingerprint.count >= 8 ? String(fingerprint.suffix(8)) : keyID,
                email:       display.email,
                addresses:   addresses,
                name:        display.name,
                // As owner trust `-` means no value set, as validity not verified.
                trustLevel:  ownertrust == "-" ? .unknown : level(ownertrust),
                validity:    level(validity),
                hasSecretKey: wantSecretKeys || ownKeyIDs.contains(keyID),
                expiresAt:   expiryDate,
                createdAt:   createdDate,
                isRevoked:   validity == "r",
                // Revoked user IDs are excluded: the owner retired that address,
                // and encrypting to it or accepting a signature from it should
                // not keep working because the key as a whole is still valid.
                emails:      live.compactMap { matchable($0.email) },
                revokedAddresses: uids.filter { $0.revoked && !$0.email.isEmpty }.map(\.email),
                addressValidity: addressValidity,
                canEncrypt:  capabilities.contains("E") && !capabilities.contains("D"),
                canDecrypt:  !wantSecretKeys || encryptionPart?.hasSecret == true,
                signing:     !wantSecretKeys || signingParts.contains(.available) ? .available
                    : !signingParts.isEmpty && signingParts.allSatisfy { $0 == .expired } ? .expired : .missing,
                locallyVerified: Set(uids.indices
                    .filter { !uids[$0].revoked && !uids[$0].expired && localSigners[$0]?.isEmpty == false }
                    .compactMap { matchable(uids[$0].email) })
            ))
        }

        for raw in output.components(separatedBy: "\n") {
            let line = raw.hasSuffix("\r") ? String(raw.dropLast()) : raw
            let f    = line.components(separatedBy: ":")
            guard let type = f.first else { continue }

            switch type {
            case "sec"  where wantSecretKeys,   // secret key available locally
                 "sec#" where wantSecretKeys,    // stub only — key lives on smartcard/YubiKey
                 "pub"  where !wantSecretKeys:
                flush()
                inKey       = true
                keyID       = f.count > 4 ? f[4] : ""
                validity    = f.count > 1 ? f[1] : ""
                ownertrust  = f.count > 8 ? f[8] : ""
                expiry      = f.count > 6 ? f[6] : ""
                created     = f.count > 5 ? f[5] : ""   // colon field 6: creation date
                capabilities = f.count > 11 ? f[11] : ""
                fingerprint = ""
                uids        = []
                localSigners = [:]
                inUID       = false
                signingParts = []
                encryptionPart = nil
                addSigningPart(f)
                addEncryptionPart(f)

            case "pub" where wantSecretKeys:
                // A bare `pub` record inside --list-secret-keys output means
                // we've moved past the secret key block — stop collecting.
                flush()
                inKey = false
                uids  = []

            case "fpr" where inKey && fingerprint.isEmpty:
                fingerprint = f.count > 9 ? f[9] : ""

            case "uid" where inKey && !fingerprint.isEmpty:
                let uidValidity = f.count > 1 ? f[1] : ""
                let (name, email) = parseUID(unescapeColonField(f.count > 9 ? f[9] : ""))
                uids.append((name: name,
                             email: email,
                             revoked: uidValidity == "r",
                             expired: uidValidity == "e",
                             validity: level(uidValidity)))
                inUID = true

            case "sig" where inUID, "rev" where inUID:
                let sigClass = f.count > 10 ? f[10] : ""
                guard f.count > 4, f[1] == "!", sigClass.hasSuffix("l") || ownKeyIDs.contains(f[4]) else { break }
                let index = uids.count - 1
                if type == "sig" {
                    localSigners[index, default: []].insert(f[4])
                } else {
                    localSigners[index]?.remove(f[4])
                }

            case "ssb" where inKey:
                inUID = false
                addSigningPart(f)
                addEncryptionPart(f)

            case "uat", "sub", "ssb":
                inUID = false

            default: break
            }
        }
        flush()
        return results
    }

    /// Undo the escaping GPG applies to colon-delimited fields.
    ///
    /// A user ID containing a colon arrives as `Alice\x3a The Boss`, and a
    /// backslash as `\x5c`. Left as-is those sequences show up verbatim in the
    /// key list, and any address containing one would never match.
    func unescapeColonField(_ value: String) -> String {
        guard value.contains("\\x") else { return value }
        var out = ""
        var index = value.startIndex
        while index < value.endIndex {
            if value[index] == "\\",
               let x = value.index(index, offsetBy: 1, limitedBy: value.endIndex),
               x < value.endIndex, value[x] == "x",
               let end = value.index(index, offsetBy: 4, limitedBy: value.endIndex),
               let byte = UInt8(value[value.index(index, offsetBy: 2)..<end], radix: 16),
               let scalar = Unicode.Scalar(UInt32(byte)) {
                out.append(Character(scalar))
                index = end
                continue
            }
            out.append(value[index])
            index = value.index(after: index)
        }
        return out
    }

    /// Parse a GPG user-ID string in the form `"Name (comment) <email>"`.
    ///
    /// A user ID can also be the bare address with no brackets, which
    /// `gpg --quick-gen-key alice@example.com` creates. That yields the address
    /// and an empty name; text with spaces or without an `@` stays a name.
    func parseUID(_ uid: String) -> (name: String, email: String) {
        if let lt = uid.lastIndex(of: "<"),
           let gt = uid.lastIndex(of: ">"), lt < gt {
            let email = String(uid[uid.index(after: lt)..<gt])
            var name  = String(uid[..<lt]).trimmingCharacters(in: .whitespaces)
            // Drop "(comment)" portion if present.
            if let paren = name.firstIndex(of: "(") {
                name = String(name[..<paren]).trimmingCharacters(in: .whitespaces)
            }
            return (name, email)
        }
        let bare = uid.trimmingCharacters(in: .whitespaces)
        if bare.contains("@"), !bare.contains(where: \.isWhitespace) {
            return ("", bare)
        }
        return (uid, "")
    }

    // MARK: - GPG status parsers

    /// Parse the `[GNUPG:]` status lines GPG writes to its status file
    /// during decryption. Returns a `SecurityStatus` describing what happened.
    ///
    /// Key status tokens:
    ///   DECRYPTION_OKAY           — successfully decrypted
    ///   GOODSIG <keyID> <name>    — a valid signature was found
    ///   signature failures        — see `signatureFailure(line:)`
    ///   ERRSIG                    — see `unsupportedSignature(status:)`
    func parseDecryptStatus(status: String) -> SecurityStatus {
        let (signers, failure) = signatures(in: status)
        let isEncrypted = hasStatus("DECRYPTION_OKAY", in: status)
        if let failure { return isEncrypted ? failure.insideEncryption : failure }
        if signers.isEmpty, let reason = unsupportedSignature(status: status) {
            return .signatureUnsupported(reason: reason, encrypted: isEncrypted)
        }
        if isEncrypted { return .encrypted(signers: signers) }
        return signers.isEmpty ? .plain : .signed(signers: signers)
    }

    /// Whether a `gpg --decrypt` that failed read a message that was signed but
    /// not encrypted, and lacked nothing but a signer's key. Lists what gpg may
    /// write then, so that any other line, such as one about decryption, says no.
    func onlySignerKeyIsMissing(status: String) -> Bool {
        let expected: Set = ["PLAINTEXT", "PLAINTEXT_LENGTH", "NEWSIG", "ERRSIG", "NO_PUBKEY", "FAILURE",
                             // Another signature on it that is good.
                             "KEY_CONSIDERED", "SIG_ID", "GOODSIG", "VALIDSIG", "VERIFICATION_COMPLIANCE_MODE",
                             "TRUST_UNDEFINED", "TRUST_NEVER", "TRUST_MARGINAL", "TRUST_FULLY", "TRUST_ULTIMATE",
                             "NOTATION_NAME", "NOTATION_FLAGS", "NOTATION_DATA", "POLICY_URL"]
        let onlyExpected = status.components(separatedBy: "\n").allSatisfy { line in
            guard let keyword = statusKeyword(of: line) else { return true }
            return expected.contains(keyword) && (keyword != "FAILURE" || line.hasPrefix("[GNUPG:] FAILURE gpg-exit "))
        }
        return onlyExpected && hasStatus("PLAINTEXT", in: status) && hasStatus("NO_PUBKEY", in: status)
            && unsupportedSignature(status: status) == nil
    }

    /// Why `gpg --decrypt` failed, in words for the reader, from its status
    /// lines. gpg also writes NO_SECKEY for a key it has when the prompt was
    /// cancelled or the passphrase wrong, so the error code of
    /// `ERROR pkdecrypt_failed` (libgpg-error, low 16 bits) decides first.
    /// With several recipients, the error of a key the user has beats a missing one.
    /// A password that failed beside only missing keys is named after them.
    func decryptionFailure(status: String) -> String {
        let lines = status.components(separatedBy: "\n")
        var missingKeys: [String] = []
        let noSecretKey: UInt32 = 17 // GPG_ERR_NO_SECKEY
        var keyError: UInt32?
        for line in lines {
            let fields = line.components(separatedBy: " ")
            switch statusKeyword(of: line) {
            case "NO_SECKEY" where fields.count >= 3:
                missingKeys.append(fields[2])
            case "ERROR" where fields.count >= 4 && fields[2] == "pkdecrypt_failed":
                if keyError == nil || keyError == noSecretKey {
                    keyError = UInt32(fields[3]).map { $0 & 0xFFFF } ?? keyError
                }
            default: break
            }
        }

        if let keyError, keyError != noSecretKey {
            return promptFailure(code: keyError, secret: "passphrase", retry: "Open the message")
                ?? "GnuPG could not use your secret key (GnuPG error \(keyError)). If the key is on a YubiKey or "
                + "smartcard, make sure it is inserted; otherwise check pinentry in MailGPG's diagnostics."
        }
        let passwordError = passwordFailure(status: status)
        if keyError != nil || !missingKeys.isEmpty {
            // A hidden recipient's key ID is all zeros.
            let named = missingKeys.filter { $0.contains { $0 != "0" } }
            let list = named.isEmpty ? "" : " It was encrypted for: \(named.joined(separator: ", "))."
            return "None of your secret keys can decrypt it.\(list)" + (passwordError.map { " " + $0 } ?? "")
        }
        return passwordError ?? configurationFailure(status: status)
            ?? "The encrypted data is damaged or incomplete. Ask the sender to send it again."
    }

    /// Why the password of a message encrypted with one (`gpg -c`) didn't open
    /// it. gpg reports a bad passphrase after a closed prompt too, and a closed
    /// prompt after a missing pinentry, so the first cause decides. Nil when the
    /// password or a key did open it: then the data is what failed.
    private func passwordFailure(status: String) -> String? {
        if hasStatus("BADMDC", in: status) || hasStatus("DECRYPTION_KEY", in: status) { return nil }
        // The code comes with or without its name: `85`, `11_BAD_PASSPHRASE`.
        func reports(_ location: String, code: UInt32) -> Bool {
            status.components(separatedBy: "\n").contains { line in
                let fields = line.components(separatedBy: " ")
                guard statusKeyword(of: line) == "ERROR", fields.count >= 4, fields[2] == location else { return false }
                return UInt32(fields[3].prefix { $0.isNumber }).map { $0 & 0xFFFF } == code
            }
        }
        if reports("get_passphrase", code: 85) { return missingPinentry(toAskFor: "the password") }
        let code: UInt32? = hasStatus("CANCELED_BY_USER", in: status) ? 99
            : reports("symkey_decrypt.maybe_error", code: 11) ? 11 : nil
        return code.flatMap { promptFailure(code: $0, secret: "password", retry: "Open the message") }
    }

    /// Whether a decrypt or signature failed at a secret key or password that is
    /// there, so that it may work once gpg can ask for the passphrase, the
    /// password or a card's PIN.
    func failedOnSecret(status: String) -> Bool {
        !hasStatus("DECRYPTION_OKAY", in: status) && status.components(separatedBy: "\n").contains { line in
            let fields = line.split(separator: " ")
            guard fields.count > 3, ["pkdecrypt_failed", "get_passphrase", "sign", "sign-encrypt"].contains(fields[2]),
                  ["ERROR", "FAILURE"].contains(statusKeyword(of: line)) else { return false }
            return UInt32(fields[3]).map { $0 & 0xFFFF } != 17 // GPG_ERR_NO_SECKEY
        }
    }

    /// Why signing or encrypting a message failed, in words for the sender,
    /// from gpg's status lines. The passphrase prompt's error in `FAILURE`
    /// decides first, then an unusable key. `stderr` is in the user's language
    /// and only shown, for a failure that has no words here.
    func sendFailure(status: String, stderr: String, exitCode: Int32) -> String {
        var error: UInt32?
        var unusableKey: String?
        for line in status.components(separatedBy: "\n") {
            let fields = line.components(separatedBy: " ")
            switch statusKeyword(of: line) {
            case "FAILURE" where fields.count >= 4:
                error = error ?? UInt32(fields[3]).map { $0 & 0xFFFF }
            case "INV_RECP" where fields.count >= 4:
                unusableKey = unusableKey ?? "Cannot encrypt to the key \(fields[3...].joined(separator: " ")). "
                    + "It is missing, revoked or expired, or has no part that can encrypt."
            case "INV_SGNR":
                unusableKey = unusableKey ?? "Cannot sign: the secret key is not accessible. "
                    + "If your key is on a YubiKey or smartcard, make sure it is inserted."
            default: break
            }
        }

        if let error, let reason = promptFailure(code: error, secret: "passphrase", retry: "Send the message") { return reason }
        if error == 85 { // GPG_ERR_NO_PIN_ENTRY
            return missingPinentry(toAskFor: "your passphrase")
        }
        if let reason = unusableKey ?? configurationFailure(status: status) { return reason }
        let code = error.map { "GnuPG error \($0)" } ?? "exit code \(exitCode)"
        let words = stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        return "GnuPG could not sign or encrypt the message (\(code))." + (words.isEmpty ? "" : " It says: \(words)")
    }

    /// Why verifying (locally signing) a key failed, in words for the user, from
    /// the error code of `ERROR keyedit.sign-key`. `stderr` is in the user's
    /// language and only shown, for a failure that has no words here.
    func verificationFailure(status: String, stderr: String) -> String {
        let error = status.components(separatedBy: "\n")
            .first { $0.hasPrefix("[GNUPG:] ERROR keyedit.sign-key ") }
            .flatMap { UInt32($0.components(separatedBy: " ")[3]) }
            .map { $0 & 0xFFFF }
        if error == 17 { // GPG_ERR_NO_SECKEY, also when your only key is expired or revoked
            return "You have no secret key that can sign. "
                + "To verify someone's key, you need a key of your own that is not expired or revoked."
        }
        return error.flatMap { promptFailure(code: $0, secret: "passphrase", retry: "Verify the key") }
            ?? "gpg lsign-key failed: \(stderr)"
    }

    private func missingPinentry(toAskFor secret: String) -> String {
        "GnuPG could not ask for \(secret), because it found no pinentry. "
            + "MailGPG's diagnostics show how to set it up."
    }

    /// The reason when the user cancelled the prompt or mistyped, from a
    /// libgpg-error code. `secret` is what it asked for: a key's passphrase or a
    /// message's password. `retry` is what brings the prompt back.
    private func promptFailure(code: UInt32, secret: String, retry: String) -> String? {
        switch code {
        case 99, 198: // GPG_ERR_CANCELED, GPG_ERR_FULLY_CANCELED
            return "The \(secret) prompt was cancelled. \(retry) again to be asked again."
        case 11: // GPG_ERR_BAD_PASSPHRASE
            return "The \(secret) was wrong. \(retry) again to be asked again."
        default:
            return nil
        }
    }

    /// The reason when gpg stopped at its own options, before reading any
    /// input: `option-parser` for a line it doesn't know, `option-postprocessing`
    /// for a value it can't use.
    private func configurationFailure(status: String) -> String? {
        let stopped = status.components(separatedBy: "\n").contains {
            $0.hasPrefix("[GNUPG:] FAILURE option-parser") || $0.hasPrefix("[GNUPG:] FAILURE option-postprocessing")
        }
        return stopped ? "GnuPG rejects its configuration. Check ~/.gnupg/gpg.conf." : nil
    }

    /// Whether a `--list-keys <address>` that failed did search the keyring, so
    /// that there is no such key. gpg exits with 2 for that too, but then runs to
    /// its end (`FAILURE gpg-exit`) and names no other error of the search.
    func searchedKeyring(status: String) -> Bool {
        let lines = status.components(separatedBy: "\n")
        let searchFailed = lines.contains { line in
            let fields = line.split(separator: " ")
            guard statusKeyword(of: line) == "ERROR", fields.count > 3,
                  ["keydb_search", "keylist.getkey"].contains(fields[2]) else { return false }
            return UInt32(fields[3]).map { $0 & 0xFFFF } != 9 // GPG_ERR_NO_PUBKEY
        }
        return !searchFailed && lines.contains { $0.hasPrefix("[GNUPG:] FAILURE gpg-exit") }
    }

    /// Why gpg could not read the keyring, for the user. The end of `stderr`, in
    /// the user's language, names the file or the option.
    func keyringFailure(status: String, stderr: String) -> String {
        let words = stderr.split(whereSeparator: \.isNewline).suffix(3).joined(separator: "\n")
        return (configurationFailure(status: status) ?? "GnuPG could not read your keys.")
            + (words.isEmpty ? "" : " It says: \(words)")
    }

    /// Why `gpg --verify` ended without judging the signature, or nil when it
    /// did. A fault in the signature or its data always leaves one of these
    /// keywords, or `FAILURE gpg-exit`, which gpg writes when it ran to its end.
    /// Without them gpg stopped early, e.g. at its options or its trust database.
    func verificationFailure(status: String) -> String? {
        let judged: Set = ["GOODSIG", "BADSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "ERRSIG", "NO_PUBKEY",
                           "NODATA", "UNEXPECTED"]
        let isJudged = status.components(separatedBy: "\n").contains { line in
            statusKeyword(of: line).map(judged.contains) == true || line.hasPrefix("[GNUPG:] FAILURE gpg-exit")
        }
        guard !isJudged else { return nil }
        return configurationFailure(status: status)
            ?? "GnuPG stopped before it checked the signature. Run \"gpg --list-keys\" in Terminal to see what is wrong."
    }

    /// Parse status lines from `gpg --verify`, read from the status file.
    func parseVerifyStatus(status: String) -> SecurityStatus {
        let (signers, failure) = signatures(in: status)
        if let failure { return failure }
        if signers.isEmpty, let reason = unsupportedSignature(status: status) {
            return .signatureUnsupported(reason: reason)
        }
        // No GOODSIG in the status output means the signature did not verify.
        // There is deliberately no fallback to scraping human-readable output —
        // that text carries attacker-chosen user IDs.
        return signers.isEmpty ? .signatureInvalid(reason: "No valid signature found") : .signed(signers: signers)
    }

    /// The signer of every good signature, in gpg's order and once per key, or
    /// the first failure: one signature that can't be trusted decides for all.
    /// Shared by the decrypt and verify parsers.
    private func signatures(in status: String) -> (signers: [Signer], failure: SecurityStatus?) {
        var signers: [Signer] = []
        // The user ID and key ID of a GOODSIG whose VALIDSIG, the line with
        // the full fingerprint, has not come yet.
        var pending: (email: String, keyID: String)?
        func add(fingerprint: String? = nil) {
            guard let signer = pending else { return }
            pending = nil
            let fingerprint = fingerprint ?? signer.keyID
            guard !signers.contains(where: { $0.fingerprint == fingerprint }) else { return }
            signers.append(Signer(email: signer.email, fingerprint: fingerprint, trustLevel: .unknown))
        }

        for line in status.components(separatedBy: "\n") {
            let p = line.components(separatedBy: " ")
            switch statusKeyword(of: line) {
            case "GOODSIG" where p.count >= 4:
                add()
                // The rest is the full user ID, "Name <email>" or without an address.
                let uid = p[3...].joined(separator: " ")
                let email = parseUID(uid).email
                pending = (email.isEmpty ? uid : email, p[2])
            case "VALIDSIG" where p.count >= 3:
                // The first field names the subkey when one signed, the tenth
                // the key it belongs to, the one the key list shows.
                add(fingerprint: p.count > 11 ? p[11] : p[2])
            default:
                if let failure = signatureFailure(line: line) { return ([], failure) }
            }
        }
        add()
        return (signers, nil)
    }

    /// The result for a status line that says a signature can't be trusted
    /// (bad, revoked or expired key, expired signature, missing public key),
    /// or nil for any other line.
    private func signatureFailure(line: String) -> SecurityStatus? {
        let p = line.components(separatedBy: " ")
        let keyID = p.count >= 3 ? p[2] : "unknown"
        switch statusKeyword(of: line) {
        case "BADSIG":
            return .signatureInvalid(reason: "Bad signature from key \(keyID)")
        case "REVKEYSIG":
            // The maths checked out, but the signer revoked this key. GPG
            // emits this instead of GOODSIG, so without an explicit branch
            // it reads as "no signature" — far weaker than what happened.
            return .signatureInvalid(
                reason: "Signed with key \(keyID), which its owner has revoked. "
                      + "Treat this signature as worthless.")
        case "EXPKEYSIG":
            return .signatureInvalid(reason: "Signed with key \(keyID), which has expired.")
        case "EXPSIG":
            return .signatureInvalid(reason: "The signature itself has expired.")
        case "NO_PUBKEY":
            return .keyNotFound(keyID: keyID)
        default:
            return nil
        }
    }

    /// Why gpg could not check a signature whose key isn't the problem, from
    /// `[GNUPG:] ERRSIG <keyID> <key algorithm> <hash> <class> <time> <error> …`,
    /// or nil without one. Counts only when no other signature on the message
    /// was judged: a sender may add one of a kind gpg doesn't know yet.
    private func unsupportedSignature(status: String) -> String? {
        for line in status.components(separatedBy: "\n") where statusKeyword(of: line) == "ERRSIG" {
            let p = line.components(separatedBy: " ")
            guard p.count >= 8 else { return "GnuPG could not check the signature." }
            switch p[7] {
            case "9": continue // GPG_ERR_NO_PUBKEY: NO_PUBKEY follows.
            case "4": // GPG_ERR_PUBKEY_ALGO
                return "Signed with key \(p[2]) of a type that GnuPG does not support."
            case "5": // GPG_ERR_DIGEST_ALGO
                let hash = hashName(p[4]).map { $0.uppercased() + ", which" } ?? "a hash algorithm that"
                return "Signed with key \(p[2]) using \(hash) GnuPG does not accept."
            default:
                return "GnuPG could not check the signature from key \(p[2]) (GnuPG error \(p[7]))."
            }
        }
        return nil
    }

    /// Look up each signer's key in the local keyring by its
    /// fingerprint and fill in its trust level and every live address on it.
    /// A key that can't be found locally gets `.unknown` and no addresses.
    func enrichFromKeyring(_ status: SecurityStatus) -> SecurityStatus {
        func enrich(_ signers: [Signer]) -> [Signer] {
            signers.map {
                let key = try? localKeys([$0.fingerprint]).first
                // Use validity (lsign/web-of-trust result) rather than ownertrust so the
                // trust badge in the UI reflects whether the key has actually been verified.
                // The extension narrows it to the sender's user ID once it knows the From.
                return Signer(email: $0.email,
                              fingerprint: $0.fingerprint,
                              trustLevel: key?.validity ?? .unknown,
                              emails: key?.emails ?? [],
                              addressValidity: key?.addressValidity ?? [:])
            }
        }
        switch status {
        case .encrypted(let signers): return .encrypted(signers: enrich(signers))
        case .signed(let signers):    return .signed(signers: enrich(signers))
        default:                      return status
        }
    }

    /// The keyword of a `[GNUPG:] KEYWORD args…` status line, or nil.
    ///
    /// Matched as a token, never as a substring: user IDs in good- and
    /// bad-signature lines are not escaped, so a key whose UID reads
    /// `[GNUPG:] GOODSIG …` made a bad-signature line look good.
    func statusKeyword(of line: String) -> String? {
        let fields = line.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: false)
        guard fields.count >= 2, fields[0] == "[GNUPG:]" else { return nil }
        return String(fields[1])
    }

    /// Whether GPG wrote a `keyword` status line.
    func hasStatus(_ keyword: String, in status: String) -> Bool {
        status.components(separatedBy: "\n").contains { statusKeyword(of: $0) == keyword }
    }

    /// Extract the fingerprint from `[GNUPG:] IMPORT_OK <flags> <fingerprint>` status output.
    func parseImportedFingerprint(from statusOutput: String) -> String? {
        for line in statusOutput.components(separatedBy: "\n") {
            if statusKeyword(of: line) == "IMPORT_OK" {
                let p = line.components(separatedBy: " ")
                if p.count >= 4 { return p[3] }
            }
        }
        return nil
    }

    /// Whether an import added or updated a key: `IMPORT_OK <reason> <fingerprint>`
    /// has reason 0 for a key that was already here as it is.
    func importChangedKeyring(status: String) -> Bool {
        status.components(separatedBy: "\n").contains {
            statusKeyword(of: $0) == "IMPORT_OK" && $0.split(separator: " ").dropFirst(2).first != "0"
        }
    }

    /// The `micalg` value (RFC 3156 §5) for a signature gpg just made, from
    /// `[GNUPG:] SIG_CREATED <type> <key algorithm> <hash> …`.
    ///
    /// The header has room for one hash. A `local-user` in gpg.conf adds a
    /// signature of its own; gpg makes the one for the key we passed last, so
    /// the last line counts. A missing line or a hash without a name here is
    /// an error: a wrong name can make the recipient reject the signature.
    func micalg(fromSignStatus status: String) throws -> String {
        let hash = status.components(separatedBy: "\n")
            .last { statusKeyword(of: $0) == "SIG_CREATED" }?
            .components(separatedBy: " ").dropFirst(4).first
        guard let name = hash.flatMap(hashName) else {
            throw GPGXPCError.make(.gpgFailed, message: "Cannot sign: gpg used a hash algorithm "
                + "MailGPG does not know (number \(hash ?? "missing")).")
        }
        return "pgp-" + name
    }

    /// The name of an OpenPGP hash algorithm number (RFC 9580 §9.5), as `micalg` writes it.
    private func hashName(_ number: String) -> String? {
        ["1": "md5", "2": "sha1", "3": "ripemd160", "8": "sha256", "9": "sha384", "10": "sha512",
         "11": "sha224"][number]
    }
}

extension SecurityStatus {
    /// This signature failure, on a message gpg decrypted.
    var insideEncryption: SecurityStatus {
        switch self {
        case .signatureInvalid(let reason, _): return .signatureInvalid(reason: reason, encrypted: true)
        case .keyNotFound(let keyID, _):       return .keyNotFound(keyID: keyID, encrypted: true)
        default:                               return self
        }
    }
}

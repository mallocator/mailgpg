// GPGServiceImpl+KeyUpdate.swift
// MailGPG (host app only)

import Foundation
import os

/// The weekly check whether the keys you encrypt to were revoked or replaced.
/// gpg asks nobody by itself, so without it a key in the keyring stays in use
/// for good, also after its owner withdrew it.
extension GPGServiceImpl {

    /// Asks about each address you have encrypted to whose last check is a week
    /// old: its mail domain, by address, and every configured keyserver, by the
    /// pinned fingerprint. Never changes a pin; `resolveKey` offers a key the
    /// domain published instead, and the pin check then stops the send.
    func updateCorrespondentKeys(at date: Date = Date()) {
        var asked: Set<String> = []
        for address in correspondents.addressesDueForKeyCheck(at: date) where !address.hasPrefix("-") {
            do {
                guard let pinned = try pinnedKey(for: address), !pinned.isRevoked else { continue }
                // Before asking: an unreachable server is asked again next
                // week, not at every run.
                correspondents.recordKeyCheck(for: address, at: date)
                try askMailDomain(for: address, pinned: pinned.fingerprint)
                if asked.insert(pinned.fingerprint).inserted {
                    for keyserver in currentKeyservers() {
                        try refresh(pinned.fingerprint, from: keyserver)
                    }
                }
            } catch {
                Self.logNSError(error as NSError, prefix: "updateCorrespondentKeys: error")
            }
        }
    }

    /// The key pinned for `email` if it was revoked, to say so rather than
    /// that there is no key.
    func revokedPinnedKey(for email: String) throws -> KeyInfo? {
        guard let key = try pinnedKey(for: email), key.isRevoked else { return nil }
        return key
    }

    private func pinnedKey(for email: String) throws -> KeyInfo? {
        guard let pinned = pinnedFingerprint(for: email) else { return nil }
        return try localKeys([pinned]).first
    }

    private func localKeys(_ fingerprints: [String]) throws -> [KeyInfo] {
        let fingerprints = try fingerprints.map {
            try validatedKeyIdentifier($0, fieldName: "fingerprint", allowShort: false)
        }
        let (out, _, _) = try gpg(["--list-keys", "--with-colons", "--fixed-list-mode"] + fingerprints)
        return parseColonOutput(String(gpgOutput: out), wantSecretKeys: false)
    }

    // MARK: - Mail domain

    private func askMailDomain(for address: String, pinned: String) throws {
        let known = correspondents.replacementKey(for: address)
        let declined = try known.map { try localKeys([$0]).isEmpty } ?? false

        let (_, _, status, _) = try gpgWithStatus(mailDomainLookup + [
            "--keyserver-options", "timeout=10",
            "--no-auto-check-trustdb",
            "--with-colons", "--fixed-list-mode",
            "--locate-external-keys", "--", address
        ])
        let published = importedFingerprints(in: status)
        guard !published.isEmpty else { return }

        if published.contains(pinned) {
            correspondents.recordReplacementKey(nil, for: address)
        } else if let known, declined, published.contains(known) {
            // You deleted this key to keep the pinned one, and the lookup just
            // brought it back.
            _ = try gpg(["--batch", "--yes", "--delete-keys", known])
        } else if let key = usableKey(for: address, in: try localKeys(published), forEncryption: true),
                  key.isUsable() {
            correspondents.recordReplacementKey(key.fingerprint, for: address)
        }
    }

    private func importedFingerprints(in status: String) -> [String] {
        status.components(separatedBy: "\n")
            .filter { statusKeyword(of: $0) == "IMPORT_OK" }
            .compactMap { $0.split(separator: " ").last.map(String.init) }
    }

    // MARK: - Keyservers

    /// Fetches what `keyserver` has for the key: a revocation, a new expiry
    /// date. gpg drops any other key in the answer.
    private func refresh(_ fingerprint: String, from keyserver: String) throws {
        let (_, _, status, _) = try gpgWithStatus([
            "--keyserver", keyserver,
            "--keyserver-options", "timeout=10",
            "--no-auto-check-trustdb",
            "--recv-keys", fingerprint
        ])
        // An answer gpg took nothing from. keys.openpgp.org strips the user IDs
        // of every revoked key, and gpg imports no key without one, not even
        // its revocation (https://dev.gnupg.org/T4393, declined).
        if hasStatus("IMPORT_RES", in: status), importedFingerprints(in: status).isEmpty {
            try importRevocation(of: fingerprint, from: keyserver)
        }
    }

    /// Imports only the revocation signatures of the key. gpg takes one on its
    /// own, and only if the revoked key made it.
    private func importRevocation(of fingerprint: String, from keyserver: String) throws {
        // The URL becomes part of a dirmngr command line.
        guard !keyserver.contains(where: \.isWhitespace) else { return }
        let answer = FileManager.default.temporaryDirectory
            .appendingPathComponent("mailgpg-key-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: answer) }
        // Through dirmngr, as gpg itself asks, for its proxy and Tor settings.
        _ = try run(GPGAgent.toolPath("gpg-connect-agent"), args: [
            "--dirmngr", "KEYSERVER --clear \(keyserver)", "/datafile \(answer.path)",
            "KS_GET -- 0x\(fingerprint)", "/bye"
        ])
        guard let armored = try? Data(contentsOf: answer), !armored.isEmpty else { return }
        let (key, _, _) = try gpg(["--batch", "--dearmor"], input: armored)
        for revocation in OpenPGPPackets.keyRevocations(in: key) {
            let (_, _, code) = try gpg(["--batch", "--no-auto-check-trustdb", "--import"], input: revocation)
            log.info("importRevocation: code=\(code)")
        }
    }
}

/// Just enough of the OpenPGP packet format (RFC 9580, section 4.2) to cut a
/// key's revocation signatures out of it.
enum OpenPGPPackets {

    /// The key revocation signature packets directly after the primary key.
    static func keyRevocations(in key: Data) -> [Data] {
        let bytes = [UInt8](key)
        var start = 0
        var found: [Data] = []
        while let packet = packet(in: bytes, at: start) {
            let isPrimaryKey = start == 0 && packet.tag == 6
            // Signature packets from version 4 on: version, then type.
            let isSignature = start > 0 && packet.tag == 2
            guard isPrimaryKey || isSignature else { break }
            if isSignature, packet.body.count > 1, bytes[packet.body.lowerBound] >= 4,
               bytes[packet.body.lowerBound + 1] == 0x20 {
                found.append(Data(bytes[start..<packet.body.upperBound]))
            }
            start = packet.body.upperBound
        }
        return found
    }

    /// The packet starting at `start`; nil at the end, and for the partial and
    /// indeterminate lengths, which keys and signatures don't use.
    private static func packet(in bytes: [UInt8], at start: Int) -> (tag: UInt8, body: Range<Int>)? {
        guard start + 1 < bytes.count, bytes[start] & 0x80 != 0 else { return nil }
        let isNewFormat = bytes[start] & 0x40 != 0
        let tag = isNewFormat ? bytes[start] & 0x3f : (bytes[start] >> 2) & 0x0f
        let first = Int(bytes[start + 1])

        /// The big-endian number in the `count` bytes from `offset` on.
        func number(at offset: Int, count: Int) -> Int? {
            guard offset + count <= bytes.count else { return nil }
            return bytes[offset..<offset + count].reduce(0) { $0 << 8 | Int($1) }
        }

        let header: Int
        let length: Int?
        if isNewFormat {
            switch first {
            case ..<192: (header, length) = (2, first)
            case ..<224: (header, length) = (3, number(at: start + 2, count: 1).map { (first - 192) << 8 + $0 + 192 })
            case 255: (header, length) = (6, number(at: start + 2, count: 4))
            default: return nil
            }
        } else {
            let lengthType = bytes[start] & 0x03
            guard lengthType < 3 else { return nil }
            let count = 1 << Int(lengthType)
            (header, length) = (1 + count, number(at: start + 1, count: count))
        }
        guard let length, start + header + length <= bytes.count else { return nil }
        return (tag, start + header..<start + header + length)
    }
}

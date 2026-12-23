// SecurityDetailView.swift
// MailGPGExtension

import SwiftUI

struct SecurityDetailView: View {
    let status: SecurityStatus

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            // Header row
            HStack(spacing: 10) {
                Image(systemName: icon)
                    .font(.title2)
                    .foregroundStyle(color)

                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.headline)
                    Text(subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Divider()

            // Content rows
            switch status {
            case .encrypted(let signers), .signed(let signers):
                if signers.isEmpty {
                    LabeledRow(label: "Signers", value: "None")
                } else {
                    // Keyed by position, not fingerprint: one key can sign a
                    // message more than once, and duplicate Identifiable ids
                    // are undefined behaviour in a ForEach.
                    ForEach(Array(signers.enumerated()), id: \.offset) { _, signer in
                        SignerRow(signer: signer)
                    }
                }

            case .signatureInvalid(let reason, _), .signatureUnchecked(let reason),
                 .signatureUnsupported(let reason, _), .decryptionFailed(let reason):
                LabeledRow(label: "Reason", value: reason)

            case .keyNotFound(let keyID, _):
                LabeledRow(label: "Key ID", value: keyID)
                FetchKeyRow(keyID: keyID)

            case .plain:
                Text("This message was sent without OpenPGP encryption or signing.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding()
        .frame(minWidth: 320)
    }

    // MARK: - Derived properties

    private var icon: String {
        switch status {
        case .encrypted:         return "lock.fill"
        case .signed:            return "checkmark.seal.fill"
        case .signatureInvalid:  return "exclamationmark.triangle.fill"
        case .signatureUnchecked, .signatureUnsupported: return "questionmark.circle.fill"
        case .decryptionFailed:  return "lock.slash.fill"
        case .keyNotFound:       return "questionmark.circle.fill"
        case .plain:             return "lock.open"
        }
    }

    private var color: Color {
        switch status {
        case .encrypted:         return .green
        case .signed:            return .blue
        case .signatureInvalid:  return .red
        case .signatureUnchecked, .signatureUnsupported: return .orange
        case .decryptionFailed:  return .red
        case .keyNotFound:       return .orange
        case .plain:             return .gray
        }
    }

    private var title: String {
        switch status {
        case .encrypted(let signers): return signers.isEmpty ? "Encrypted" : "Encrypted & Signed"
        case .signed:            return "Signed"
        case .signatureInvalid:  return "Invalid Signature"
        case .signatureUnchecked, .signatureUnsupported: return "Signature Not Checked"
        case .decryptionFailed:  return "Decryption Failed"
        case .keyNotFound:       return "Key Not Found"
        case .plain:             return "No Encryption"
        }
    }

    private var subtitle: String {
        switch status {
        case .encrypted(let signers): return signers.isEmpty ? "This message was encrypted with OpenPGP." : "This message was encrypted and signed with OpenPGP."
        case .signed:            return "Signed by the sender, and unaltered since."
        // Deliberately neutral. This status now covers a signature that does not
        // match the content, one made by a revoked key, one made by an expired
        // key, and one whose signer is not the address the message claims to
        // come from — and the signature does verify in three of those four. The
        // specific reason is shown in the row below; asserting the wrong one
        // here is worse than saying less.
        case .signatureInvalid:  return "This signature cannot be trusted."
        case .signatureUnchecked: return "Open the message again to retry."
        case .signatureUnsupported: return "It does not confirm who sent this message."
        case .decryptionFailed:  return "This message could not be decrypted."
        case .keyNotFound:       return "Signature could not be verified."
        case .plain:             return "Anyone could read or modify this message in transit."
        }
    }
}

// MARK: - Subviews

/// One row per signer showing email, key ID and trust badge.
private struct SignerRow: View {
    let signer: Signer

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(signer.email)
                    .font(.callout)
                    .textSelection(.enabled)
                Spacer()
                // Security details should always surface signer trust, including unknown keys.
                TrustLevelBadge(level: signer.trustLevel, showUnverified: true)
            }
            Text("Key ID: \(signer.keyID)")
                .font(.caption)
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
            if let fingerprint = signer.fullFingerprint {
                Text("Fingerprint: \(fingerprint)")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
                    .textSelection(.enabled)
                    // Wraps in a narrow sheet: a cut fingerprint can't be compared.
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(8)
        .background(.quaternary)
        .clipShape(RoundedRectangle(cornerRadius: 6))
    }
}

/// Looks the missing signer key up on the keyservers when the reader asks.
/// MailGPG never does so on its own: the lookup tells the keyserver when and
/// from where the message was read.
private struct FetchKeyRow: View {
    let keyID: String

    private enum Outcome { case idle, fetching, fetched, notFound, failed(String) }
    @State private var outcome = Outcome.idle

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(message)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if showsButton {
                Button("Fetch Key") { fetch() }
                    .disabled(isFetching)
            }
        }
    }

    private var message: String {
        switch outcome {
        case .idle, .fetching:
            return "The signing key is not in your keychain. Fetching it asks your keyservers for it,"
                + " and tells them you are reading a message signed with it."
        case .fetched:
            return "Key imported. Open the message again to check its signature."
        case .notFound:
            return "None of your keyservers has this key."
        case .failed(let reason):
            return "Could not fetch the key: \(reason)"
        }
    }

    private var isFetching: Bool {
        if case .fetching = outcome { return true }
        return false
    }

    private var showsButton: Bool {
        guard keyID != "unknown" else { return false }
        if case .fetched = outcome { return false }
        return true
    }

    private func fetch() {
        outcome = .fetching
        Task {
            do {
                if try await GPGService.shared.fetchKey(keyID: keyID) != nil {
                    outcome = .fetched
                } else {
                    outcome = .notFound
                }
            } catch {
                outcome = .failed(error.localizedDescription)
            }
        }
    }
}

/// A simple two-column label/value row.
private struct LabeledRow: View {
    let label: String
    let value: String

    var body: some View {
        HStack(alignment: .top) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(width: 80, alignment: .leading)
            Text(value)
                .font(.caption)
                .textSelection(.enabled)
        }
    }
}

// MARK: - Previews

#Preview("Encrypted + signed") {
    SecurityDetailView(status: .encrypted(signers: [
        Signer(email: "alice@example.com", fingerprint: "AB12CD34EF5678901234567890ABCDEF01234567", trustLevel: .full),
        Signer(email: "bob@example.com", fingerprint: "FF0011223344556677889900AABBCCDDEEFF0011", trustLevel: .unknown),
    ]))
}

#Preview("Signed") {
    SecurityDetailView(status: .signed(signers: [
        Signer(email: "alice@example.com", fingerprint: "AB12CD34EF5678901234567890ABCDEF01234567", trustLevel: .ultimate),
    ]))
}

#Preview("Key not found") {
    SecurityDetailView(status: .keyNotFound(keyID: "0xDEADBEEF"))
}

#Preview("Signature invalid") {
    SecurityDetailView(status: .signatureInvalid(reason: "Content modified after signing"))
}

#Preview("Signature not checked") {
    SecurityDetailView(status: .signatureUnchecked(reason: "GnuPG rejects its configuration. Check ~/.gnupg/gpg.conf."))
}

#Preview("Signature not supported") {
    SecurityDetailView(status: .signatureUnsupported(
        reason: "Signed with key 801F7868545A79A0 using MD5, which GnuPG does not accept.", encrypted: true))
}

#Preview("Plain") {
    SecurityDetailView(status: .plain)
}

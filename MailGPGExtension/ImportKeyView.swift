// ImportKeyView.swift
// MailGPGExtension

import SwiftUI

/// "Import this key?": what the key says about itself, before it is added.
struct ImportKeyView: View {
    let preview: KeyImportPreview
    @ObservedObject var keyImport: KeyImport

    private var key: KeyInfo { preview.key }

    var body: some View {
        VStack(spacing: 0) {
            Text("Import this key?")
                .font(.headline)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(12)
            Divider()
            List {
                Section("Identity") {
                    LabeledContent("Name", value: key.name.isEmpty ? "—" : key.name)
                    AddressRow(addresses: key.addresses, single: "Address")
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Fingerprint")
                        Text(key.formattedFingerprint)
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    LabeledContent("Expires") {
                        if let expiry = key.expiresAt {
                            Text((expiry < Date() ? "Expired " : "")
                                 + expiry.formatted(date: .long, time: .omitted))
                                .foregroundStyle(expiry < Date() ? Color.red : Color.secondary)
                        } else {
                            Text("Never")
                        }
                    }
                    if key.isRevoked {
                        LabeledContent("Status") {
                            Text("REVOKED").foregroundStyle(.red).bold()
                        }
                    }
                }
                Section { note }
            }
            Divider()
            // Outside the list: in a low panel it would be scrolled out of sight there.
            if let other = preview.otherKeys.first {
                warning(for: other).padding([.horizontal, .top], 10)
            }
            HStack {
                if keyImport.isWorking { ProgressView().controlSize(.small) }
                Spacer()
                Button("Cancel") { keyImport.cancel() }
                    .keyboardShortcut(.cancelAction)
                Button("Import Key") { Task { await keyImport.confirm() } }
                    .keyboardShortcut(.defaultAction)
            }
            .disabled(keyImport.isWorking)
            .padding(10)
        }
    }

    private func warning(for other: KeyImportPreview.OtherKey) -> some View {
        let more = preview.otherKeys.count - 1
        return WarningBox {
            Text("You already have a different key for \(other.address) (ID \(other.keyID))"
                 + (more > 0 ? ", and \(more) more for this key's addresses. " : ". ")
                 + "Importing this one doesn't replace it. "
                 + "Ask \(key.name.isEmpty ? "the owner" : key.name) whether the key changed.")
                .font(.caption)
        }
    }

    private var note: some View {
        Text(preview.isUpdate
             ? "You already have this key. Importing updates it, for example with a new expiry date or "
             + "address. It doesn't change what you verified."
             : "The key is added as unverified. Compare the fingerprint with its owner, in person or by "
             + "phone, then verify it in Manage Keys.")
            .font(.caption)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// Every address on a key. `single` is the label for a key with one address or none.
struct AddressRow: View {
    let addresses: [String]
    let single: String

    var body: some View {
        LabeledContent(addresses.count > 1 ? "Addresses" : single) {
            VStack(alignment: .trailing) {
                if addresses.isEmpty { Text("—") }
                ForEach(addresses, id: \.self) { Text($0) }
            }
        }
    }
}

private struct WarningBox<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
                .accessibilityLabel("Warning")
            VStack(alignment: .leading, spacing: 2) { content }
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        .padding(10)
        .background(.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
    }
}

/// The bar under the key list: the Import Key button, and above it why the last try added nothing.
struct ImportKeyBar: View {
    @ObservedObject var keyImport: KeyImport

    var body: some View {
        VStack(spacing: 0) {
            if let failure = keyImport.failure {
                WarningBox {
                    Text(failure.title).font(.callout)
                    Text(failure.message).font(.caption).foregroundStyle(.secondary)
                }
                .padding(10)
            }
            Divider()
            HStack {
                Menu {
                    Button("From Clipboard", systemImage: "doc.on.clipboard") {
                        Task { await keyImport.readClipboard() }
                    }
                    Button("From File…", systemImage: "folder") { keyImport.chooseFile() }
                } label: {
                    Label("Import Key", systemImage: "square.and.arrow.down")
                }
                .fixedSize()
                .disabled(keyImport.isWorking)
                if keyImport.isWorking { ProgressView().controlSize(.small) }
                Spacer()
            }
            .padding(10)
        }
    }
}

// KeyManagementView.swift
// MailGPGExtension

import SwiftUI

struct KeyManagementView: View {
    @ObservedObject var keyImport: KeyImport
    @State private var selectedTab: Int
    private let helper: Helper

    /// Where the tabs get the keys and keep the default one. Tests replace it.
    struct Helper {
        var secretKeys: @MainActor () async throws -> [KeyInfo] = { try await GPGService.shared.listSecretKeys() }
        var publicKeys: @MainActor () async throws -> [KeyInfo] = { try await GPGService.shared.listPublicKeys() }
        var preferredKey: @MainActor () async -> String? = { await GPGService.shared.getDefaultSigningKey() }
        var setPreferredKey: @MainActor (String) async -> Void = {
            await GPGService.shared.setDefaultSigningKey($0)
        }
    }

    init(keyImport: KeyImport, helper: Helper = Helper()) {
        self.keyImport = keyImport
        self.helper = helper
        _selectedTab = State(initialValue: keyImport.isPending ? 1 : 0)
    }

    var body: some View {
        Group {
            if let candidate = keyImport.candidate {
                ImportKeyView(preview: candidate.preview, keyImport: keyImport)
            } else {
                tabs
            }
        }
        // Without it the wrapping messages are measured as one narrow column and the panel grows off the screen.
        .frame(minWidth: 280)
        .navigationTitle("Key Management")
        .onDisappear { keyImport.dismissFailure() }
    }

    private var tabs: some View {
        VStack(spacing: 0) {
            Picker("Tab", selection: $selectedTab) {
                Label("My Keys", systemImage: "key.fill").tag(0)
                Label("All Public Keys", systemImage: "person.2.fill").tag(1)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .padding(.horizontal)
            .padding(.vertical, 8)

            Divider()

            Group {
                if selectedTab == 0 {
                    MyKeysTab(helper: helper)
                } else {
                    PublicKeysTab(helper: helper)
                }
            }
            // An empty state is only as tall as its text: without this the tabs move to the middle with it.
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            if selectedTab == 1 {
                ImportKeyBar(keyImport: keyImport)
            }
        }
    }
}

// MARK: - My Keys tab (secret keys)

private struct MyKeysTab: View {
    let helper: KeyManagementView.Helper
    @State private var keys: [KeyInfo] = []
    @State private var defaultFingerprint: String? = nil
    @State private var isLoading = false
    @State private var errorMessage: String? = nil

    var body: some View {
        Group {
            if isLoading {
                ProgressView("Loading keys…")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let error = errorMessage {
                ContentUnavailableView("Error", systemImage: "exclamationmark.triangle",
                                       description: Text(error))
            } else if keys.isEmpty {
                ContentUnavailableView("No Secret Keys",
                                       systemImage: "key.slash",
                                       description: Text("No GPG secret keys found on this device."))
            } else {
                List(keys) { key in
                    SecretKeyRow(key: key,
                                 isDefault: key.fingerprint == defaultFingerprint,
                                 onSelect: { setDefault(key.fingerprint) })
                }
            }
        }
        .task { await loadKeys() }
        .refreshable { await loadKeys() }
    }

    private func loadKeys() async {
        isLoading = true
        errorMessage = nil
        do {
            keys = try await helper.secretKeys()
            defaultFingerprint = await helper.preferredKey()
        } catch {
            errorMessage = error.localizedDescription
        }
        isLoading = false
    }

    private func setDefault(_ fingerprint: String) {
        Task {
            await helper.setPreferredKey(fingerprint)
            defaultFingerprint = fingerprint
        }
    }
}

private struct SecretKeyRow: View {
    let key: KeyInfo
    /// Whether it is the stored default. It counts only while the key can sign.
    let isDefault: Bool
    let onSelect: () -> Void

    var body: some View {
        if let problem = key.signingProblem() {
            row(problem: problem)
                .accessibilityElement(children: .combine)
        } else {
            Button(action: onSelect) { row(problem: nil) }
                .buttonStyle(.plain)
        }
    }

    private func row(problem: String?) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(key.name.isEmpty ? key.email : key.name)
                    .font(.callout)
                    .foregroundStyle(problem == nil ? .primary : .secondary)
                Text(key.email)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                HStack(spacing: 4) {
                    Text("ID: \(key.keyID)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    if let expiry = key.expiresAt {
                        Text("· Expires \(expiry.formatted(date: .abbreviated, time: .omitted))")
                            .font(.caption2)
                            .foregroundStyle(expiry < Date() ? Color.red : Color.secondary)
                    }
                }
                if let problem {
                    Text("Can't sign: \(problem)")
                        .font(.caption2)
                        .foregroundStyle(.red)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer()
            if isDefault && problem == nil {
                Image(systemName: "checkmark.circle.fill")
                    .foregroundStyle(.blue)
                    .accessibilityLabel("Default signing key")
            }
        }
    }
}

// MARK: - All Public Keys tab

private struct PublicKeysTab: View {
    let helper: KeyManagementView.Helper
    @State private var keys: [KeyInfo] = []
    @State private var isLoading = false
    @State private var errorMessage: String? = nil
    @State private var searchText = ""

    private var filteredKeys: [KeyInfo] {
        if searchText.isEmpty { return keys }
        let q = searchText.lowercased()
        // `emails` holds only the usable addresses: none for an expired or revoked key.
        return keys.filter { key in
            ([key.name, key.email] + key.addresses + key.revokedAddresses).contains { $0.lowercased().contains(q) }
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            // Not `.searchable`: its field goes into the window's toolbar, and Mail's popover has none.
            SearchField(text: $searchText, prompt: "Filter by name or email")
                .padding(.horizontal)
                .padding(.vertical, 8)
            Divider()
            list
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .task { await loadKeys() }
        .refreshable { await loadKeys() }
    }

    private var list: some View {
        Group {
            if isLoading {
                ProgressView("Loading keys…")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let error = errorMessage {
                ContentUnavailableView("Error", systemImage: "exclamationmark.triangle",
                                       description: Text(error))
            } else if keys.isEmpty {
                ContentUnavailableView("No Public Keys",
                                       systemImage: "key.slash",
                                       description: Text("No GPG public keys found on this device."))
            } else if filteredKeys.isEmpty {
                ContentUnavailableView.search(text: searchText)
            } else {
                List(filteredKeys) { key in
                    NavigationLink {
                        KeyDetailView(key: key, onDeleted: { await loadKeys() })
                    } label: {
                        PublicKeyRow(key: key)
                    }
                }
            }
        }
    }

    private func loadKeys() async {
        isLoading = true
        errorMessage = nil
        do {
            keys = try await helper.publicKeys()
                .sorted { $0.email.lowercased() < $1.email.lowercased() }
        } catch {
            errorMessage = error.localizedDescription
        }
        isLoading = false
    }
}

private struct SearchField: NSViewRepresentable {
    @Binding var text: String
    let prompt: String

    func makeCoordinator() -> Coordinator { Coordinator(text: $text) }

    func makeNSView(context: Context) -> NSSearchField {
        let field = NSSearchField()
        field.placeholderString = prompt
        field.setAccessibilityLabel(prompt)
        field.delegate = context.coordinator
        // An assistive app sets the text without typing: only the action tells.
        field.target = context.coordinator
        field.action = #selector(Coordinator.search)
        return field
    }

    func updateNSView(_ field: NSSearchField, context: Context) {
        context.coordinator.text = $text
        if field.stringValue != text { field.stringValue = text }
    }

    @MainActor
    final class Coordinator: NSObject, NSSearchFieldDelegate {
        var text: Binding<String>

        init(text: Binding<String>) { self.text = text }

        func controlTextDidChange(_ notification: Notification) {
            guard let field = notification.object as? NSSearchField else { return }
            search(field)
        }

        @objc func search(_ field: NSSearchField) { text.wrappedValue = field.stringValue }
    }
}

private struct PublicKeyRow: View {
    let key: KeyInfo

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack {
                Text(key.name.isEmpty ? key.email : key.name)
                    .font(.callout)
                Spacer()
                TrustLevelBadge(level: key.weakestValidity)
            }
            Text(key.email)
                .font(.caption)
                .foregroundStyle(.secondary)
            HStack(spacing: 4) {
                Text("ID: \(key.keyID)")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                if let expiry = key.expiresAt {
                    Text("· Expires \(expiry.formatted(date: .abbreviated, time: .omitted))")
                        .font(.caption2)
                        .foregroundStyle(expiry < Date() ? Color.red : Color.secondary)
                }
                if key.isRevoked {
                    Text("· REVOKED")
                        .font(.caption2)
                        .foregroundStyle(.red)
                }
            }
        }
    }
}

// MARK: - Trust level badge

/// Displays the calculated key validity (lsign / web-of-trust result).
/// Shows nothing for unknown/unverified keys to avoid cluttering the list.
struct TrustLevelBadge: View {
    let level: TrustLevel

    var showUnverified: Bool

    init(level: TrustLevel, showUnverified: Bool = false) {
        self.level = level
        self.showUnverified = showUnverified
    }

    var body: some View {
        switch level {
        case .ultimate: badge("My Key",     color: .blue)
        case .full:     badge("Verified",   color: .green)
        case .marginal: badge("Marginal",   color: .yellow)
        case .none, .unknown:
            if showUnverified { badge("Unverified", color: .secondary) } else { EmptyView() }
        }
    }

    private func badge(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.caption2)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.15))
            .foregroundStyle(color)
            .clipShape(Capsule())
    }
}

// ComposeSecurityView.swift
// MailGPGExtension

import Combine
import MailKit
import SwiftUI

// MARK: - Shared store

/// Singleton that owns all per-session states so both ComposeSessionHandler
/// and MessageSecurityHandler can read the same sign/encrypt toggles.
final class ComposeStateStore: @unchecked Sendable {
    static let shared = ComposeStateStore()

    /// Mail doesn't report every closed window (MGP-105), so states stay until
    /// the extension restarts. That is harmless: each holds only recipients'
    /// key details and a header of some kilobytes, no message. Dropping old ones
    /// would make a window left open for long refuse to encrypt.
    private var states: [UUID: ComposeSessionState] = [:]
    /// What the last key lookup found per address (lowercased), in any window.
    /// For deciding what to offer, never for choosing keys to encrypt to. Limited
    /// because closed windows aren't all reported; an address dropped while its
    /// window is open is offered both until its next lookup.
    private var lookups = BoundedEntries<(status: RecipientKeyStatus, key: KeyInfo?)>(limit: lookupLimit)
    static let lookupLimit = 1000
    /// The dictionaries are written from Mail's compose callbacks and read from
    /// the async recipient-annotation task and from the security handler, which
    /// are not the same thread. A Swift Dictionary read concurrently with a
    /// write is undefined behaviour, and the failure mode is a crash inside
    /// Mail rather than anything that looks like it came from here.
    private let lock = NSLock()

    @discardableResult
    func register(_ session: MEComposeSession) -> ComposeSessionState {
        let state = ComposeSessionState()
        lock.lock()
        states[session.sessionID] = state
        lock.unlock()
        return state
    }

    func state(for sessionID: UUID) -> ComposeSessionState? {
        lock.lock()
        defer { lock.unlock() }
        return states[sessionID]
    }

    func remove(_ sessionID: UUID) {
        lock.lock()
        states.removeValue(forKey: sessionID)
        lock.unlock()
    }

    /// A lookup still running keeps the address's last result: Mail may ask
    /// for the offer at that moment and not again until the message changes.
    func recordLookups(status: [String: RecipientKeyStatus], keys: [String: KeyInfo]) {
        lock.lock()
        defer { lock.unlock() }
        for (email, found) in status where found != .loading { lookups.insert((found, keys[email]), for: email) }
    }

    func lookups(for emails: [String]) -> (status: [String: RecipientKeyStatus], keys: [String: KeyInfo]) {
        lock.lock()
        defer { lock.unlock() }
        var status: [String: RecipientKeyStatus] = [:]
        var keys: [String: KeyInfo] = [:]
        for email in emails {
            guard let known = lookups[email] else { continue }
            status[email] = known.status
            keys[email] = known.key
        }
        return (status, keys)
    }

    /// Whether any compose window is still open. Used to decide whether cached
    /// outgoing-message state is still needed.
    var isEmpty: Bool {
        lock.lock()
        defer { lock.unlock() }
        return states.isEmpty
    }
}

// MARK: - Shared state

/// Observable state shared between ComposeSessionHandler and ComposeSecurityView.
/// One instance is created per compose session. The compose and security
/// handlers reach it from Mail's XPC queues, so it is sent across threads;
/// every write goes through the main actor, where the view observes it.
final class ComposeSessionState: ObservableObject, @unchecked Sendable {
    /// Per-recipient key availability. Keyed by email address (lowercased).
    @Published var recipientKeyStatus: [String: RecipientKeyStatus] = [:]
    /// The `KeyInfo` for each recipient that has a key. Keyed by email address (lowercased).
    /// For display: `MessageSecurityHandler` takes the keys to encrypt to from the keyring at Send.
    @Published var recipientKeys: [String: KeyInfo] = [:]
    /// Prepared Autocrypt header value for this compose session, or nil when
    /// the feature is off or the sender has no usable key. Computed when the
    /// session opens so `additionalHeaders` — which must answer synchronously —
    /// has it ready by send time.
    @Published var autocryptHeader: String?
    /// Whether the From address can sign. The panel looks it up each time it appears.
    @MainActor @Published var signing = SigningStatus.checking
    /// The key being imported in Manage Keys. Here, so it outlives the panel.
    @MainActor private(set) lazy var keyImport = KeyImport()

    /// Encryption is only possible when every recipient has a known public key.
    var encryption: EncryptionStatus {
        // A failed lookup comes first: it says nothing about the keys.
        for (_, status) in recipientKeyStatus.sorted(by: { $0.key < $1.key }) {
            if case .lookupFailed(let reason) = status { return .unavailable(reason) }
        }
        let statuses = recipientKeyStatus.values
        if statuses.isEmpty { return .noRecipients }
        if statuses.allSatisfy({ $0 == .found }) { return .available }
        if statuses.allSatisfy({ $0 == .found || $0 == .loading }) { return .checking }
        return .unavailable("Some recipients have no usable key.")
    }
}

/// What the panel says about encrypting to the recipients.
enum EncryptionStatus: Equatable {
    case noRecipients
    /// A lookup still runs, and no recipient has a problem so far.
    case checking
    case available
    /// With the reason shown to the user.
    case unavailable(String)
}

// MARK: - View

struct ComposeSecurityView: View {
    @ObservedObject var state: ComposeSessionState
    /// Why nothing can be signed or encrypted, once a ping failed.
    @State private var helperProblem: String?
    @State private var showsKeys: Bool
    /// The From address now; it can change while the window is open.
    private let sender: @MainActor () -> String
    private let helper: Helper
    /// Told the height the first page needs at the panel's width.
    private let onHeightChange: (CGFloat) -> Void

    /// What the panel asks the helper. Tests replace it.
    struct Helper {
        var ping: @MainActor () async throws -> Void = { _ = try await GPGService.shared.ping() }
        var secretKeys: @MainActor () async throws -> [KeyInfo] = { try await GPGService.shared.listSecretKeys() }
    }

    init(state: ComposeSessionState, sender: @escaping @MainActor () -> String, helper: Helper = Helper(),
         onHeightChange: @escaping (CGFloat) -> Void = { _ in }) {
        self.state = state
        self.sender = sender
        self.helper = helper
        self.onHeightChange = onHeightChange
        // The file dialog closed the panel: go back to where its result is.
        _showsKeys = State(initialValue: state.keyImport.isPending)
    }

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 12) {
                if let helperProblem {
                    HStack(spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.yellow)
                        Text(helperProblem)
                            .font(.caption)
                            .foregroundStyle(.primary)
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.yellow.opacity(0.15), in: RoundedRectangle(cornerRadius: 8))
                }

                Text("OpenPGP")
                    .font(.headline)

                Divider()

                // Status indicators
                SigningRow(status: state.signing)
                EncryptionRow(status: state.encryption)

                Text("Use Mail's toolbar buttons to sign or encrypt.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)

                // Recipient key status list
                if !state.recipientKeyStatus.isEmpty {
                    Divider()

                    VStack(alignment: .leading, spacing: 6) {
                        Text("Recipients")
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        ForEach(
                            state.recipientKeyStatus.sorted(by: { $0.key < $1.key }),
                            id: \.key
                        ) { email, keyStatus in
                            RecipientRow(email: email,
                                         status: keyStatus,
                                         key: state.recipientKeys[email])
                        }
                    }
                }

                Divider()

                PGPOptionsToggles()

                Button {
                    showsKeys = true
                } label: {
                    Label("Manage Keys", systemImage: "key.2.on.ring")
                        .font(.callout)
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderless)

                NavigationLink {
                    KeyserverSettingsView()
                } label: {
                    Label("Keyservers", systemImage: "server.rack")
                        .font(.callout)
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderless)

                NavigationLink {
                    DiagnosticsView()
                } label: {
                    Label("Diagnostics", systemImage: "stethoscope")
                        .font(.callout)
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderless)
            }
            .padding(.horizontal)
            .padding(.top, 40)
            .padding(.bottom, 40)
            // Without an ideal width, the helper bar asks for one long line and the height for that.
            .frame(minWidth: 280, idealWidth: 285)
            .fixedSize(horizontal: false, vertical: true)
            .onGeometryChange(for: CGFloat.self, of: \.size.height, action: onHeightChange)
            .navigationDestination(isPresented: $showsKeys) {
                KeyManagementView(keyImport: state.keyImport)
            }
            .task {
                // Runs each time the panel appears: don't show the answer for an earlier From address.
                state.signing = .checking
                do {
                    try await helper.ping()
                    helperProblem = nil
                } catch {
                    if GPGServiceConnection.availability(afterFailedPing: error) == .gpgNotFound {
                        helperProblem = GPGXPCError.gpgNotFoundMessage
                        state.signing = .unavailable(GPGXPCError.gpgNotFoundMessage)
                    } else {
                        helperProblem = GPGXPCError.hostAppNotRunningMessage
                        state.signing = .unavailable("The MailGPG helper is not running.")
                    }
                    return
                }
                let signing = await SigningStatus.load(sender: sender, secretKeys: helper.secretKeys)
                // Closed meanwhile: a reopened panel looks it up itself.
                if !Task.isCancelled { state.signing = signing }
            }
        }
    }
}

// MARK: - Subviews

private struct SigningRow: View {
    let status: SigningStatus

    var body: some View {
        switch status {
        case .checking:
            StatusRow(icon: "signature", title: "Checking signing…", mark: .checking)
        case .available:
            StatusRow(icon: "signature", iconColor: .blue, title: "Signing available", mark: .available)
        case .unavailable(let reason):
            // A long address may wrap after "@" and "."; otherwise it gets a hyphen that isn't in it.
            StatusRow(icon: "signature", title: "Signing unavailable",
                      reason: reason.replacing(/[@.]/) { "\($0.output)\u{200B}" }, mark: .unavailable)
        }
    }
}

private struct EncryptionRow: View {
    let status: EncryptionStatus

    var body: some View {
        switch status {
        case .noRecipients:
            StatusRow(icon: "lock.open", title: "Encryption unavailable", mark: .unavailable)
        case .checking:
            StatusRow(icon: "lock.open", title: "Checking encryption…", mark: .checking)
        case .available:
            StatusRow(icon: "lock.fill", iconColor: .green, title: "Encryption available", mark: .available)
        case .unavailable(let reason):
            StatusRow(icon: "lock.open", title: "Encryption unavailable", reason: reason, mark: .unavailable)
        }
    }
}

private struct StatusRow: View {
    enum Mark { case checking, available, unavailable }

    let icon: String
    var iconColor = Color.secondary
    let title: String
    var reason: String?
    let mark: Mark

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: icon)
                .foregroundStyle(iconColor)
                .frame(width: 20, alignment: .center)
            VStack(alignment: .leading, spacing: 1) {
                Text(title)
                    .font(.callout)
                if let reason {
                    Text(reason)
                        .font(.caption2)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer()
            switch mark {
            case .checking:
                ProgressView()
                    .controlSize(.mini)
            case .available:
                Image(systemName: "checkmark.circle.fill")
                    .foregroundStyle(.green)
            case .unavailable:
                Image(systemName: "xmark.circle.fill")
                    .foregroundStyle(.orange)
            }
        }
    }
}

/// The three policy switches, in their own view.
///
/// Not a style choice: SwiftUI type-checks a view body as one expression, and
/// folding these into the main VStack — three modifier chains whose `.help`
/// text was built with string concatenation — pushed it past the compiler's
/// budget and failed the build outright. Small bodies and plain literals.
private struct PGPOptionsToggles: View {
    @State private var knownOnly: Bool = GPGService.shared.getKnownCorrespondentsOnly()
    @State private var autocryptEnabled: Bool = GPGService.shared.getAutocryptEnabled()
    @State private var protectSubject: Bool = GPGService.shared.getProtectSubject()

    private static let knownOnlyHelp = """
        Signing and encryption are offered only for people who have sent you PGP \
        mail, who publish a key through Web Key Directory, who you have encrypted \
        to before, or whose key you verified in Manage Keys. With "Attach my key" \
        on, an Autocrypt header in their mail counts too. Stops signed mail \
        reaching clients that show it as a cryptic attachment, and stops \
        encryption to keys nobody has used in years.
        """

    private static let autocryptHelp = """
        Adds your public key to outgoing mail as an Autocrypt header, and picks up \
        correspondents' keys from the mail they send you — so key exchange happens \
        through the correspondence instead of a keyserver.
        """

    private static let protectSubjectHelp = """
        Moves the Subject into the encrypted part of the message. Recipients whose \
        mail client does not support protected headers will see "..." instead.
        """

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Toggle("Only offer PGP to known correspondents", isOn: $knownOnly)
                .onChange(of: knownOnly) { _, value in
                    GPGService.shared.setKnownCorrespondentsOnly(value)
                }
                .help(Self.knownOnlyHelp)

            Toggle("Attach my key (Autocrypt)", isOn: $autocryptEnabled)
                .onChange(of: autocryptEnabled) { _, value in
                    GPGService.shared.setAutocryptEnabled(value)
                }
                .help(Self.autocryptHelp)

            Toggle("Hide subject line", isOn: $protectSubject)
                .onChange(of: protectSubject) { _, value in
                    GPGService.shared.setProtectSubject(value)
                }
                .help(Self.protectSubjectHelp)
        }
        .font(.callout)
        .toggleStyle(.checkbox)
        .fixedSize(horizontal: false, vertical: true)
    }
}

private struct RecipientRow: View {
    let email: String
    let status: RecipientKeyStatus
    /// The key that would actually be used. Nil while loading or when none was found.
    let key: KeyInfo?

    /// A key is only worth a green badge once it has been verified locally.
    /// Anything auto-fetched from a keyserver starts out unverified, and the UI
    /// must say so — encryption runs with `--trust-model always`, so nothing
    /// else in the pipeline will.
    private var verified: Bool { key?.isTrusted(for: email) ?? false }

    var body: some View {
        HStack(spacing: 6) {
            icon
            Text(email)
                .font(.caption)
                .textSelection(.enabled)
                .lineLimit(1)
            Spacer()
            statusLabel
        }
    }

    @ViewBuilder
    private var icon: some View {
        switch status {
        case .found:
            Image(systemName: verified ? "key.fill" : "key")
                .font(.caption)
                .foregroundStyle(verified ? Color.green : Color.orange)
        case .keyChanged, .keyRevoked:
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.caption)
                .foregroundStyle(Color.red)
        case .notFound:
            Image(systemName: "key.slash")
                .font(.caption)
                .foregroundStyle(.orange)
        case .lookupFailed:
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.caption)
                .foregroundStyle(.orange)
        case .loading:
            ProgressView()
                .controlSize(.mini)
        }
    }

    @ViewBuilder
    private var statusLabel: some View {
        switch status {
        case .found:
            VStack(alignment: .trailing, spacing: 0) {
                Text(key?.keyID ?? "Key found")
                    .font(.caption2)
                    .monospaced()
                    .textSelection(.enabled)
                    .foregroundStyle(verified ? Color.green : Color.orange)
                Text(verified ? "verified" : "unverified")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        case .keyChanged, .keyRevoked:
            VStack(alignment: .trailing, spacing: 0) {
                Text(key?.keyID ?? "unknown")
                    .font(.caption2)
                    .monospaced()
                    .textSelection(.enabled)
                    .foregroundStyle(Color.red)
                Text(status == .keyRevoked ? "key revoked" : "key changed")
                    .font(.caption2)
                    .foregroundStyle(Color.red)
            }
        case .notFound:
            Text("No key")
                .font(.caption2)
                .foregroundStyle(.orange)
        case .lookupFailed:
            Text("Lookup failed")
                .font(.caption2)
                .foregroundStyle(.orange)
        case .loading:
            Text("Looking up…")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }
}

// MARK: - Previews

#Preview("All keys found") {
    let state = ComposeSessionState()
    state.recipientKeyStatus = [
        "alice@example.com": .found,
        "bob@example.com": .found,
    ]
    return ComposeSecurityView(state: state, sender: { "me@example.com" })
}

#Preview("Missing key") {
    let state = ComposeSessionState()
    state.recipientKeyStatus = [
        "alice@example.com": .found,
        "carol@example.com": .notFound,
    ]
    return ComposeSecurityView(state: state, sender: { "me@example.com" })
}

#Preview("Looking up a key") {
    let state = ComposeSessionState()
    state.recipientKeyStatus = [
        "alice@example.com": .found,
        "bob@example.com": .loading,
    ]
    return ComposeSecurityView(state: state, sender: { "me@example.com" })
}

#Preview("No recipients yet") {
    ComposeSecurityView(state: ComposeSessionState(), sender: { "me@example.com" })
}

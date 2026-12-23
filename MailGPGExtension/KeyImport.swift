// KeyImport.swift
// MailGPGExtension

import AppKit
import Combine

/// Importing a key someone sent you: read it, show it, add it once confirmed.
///
/// Belongs to the compose session, not to a view: the file dialog can close
/// Mail's panel, and its result then waits here until the panel opens again.
@MainActor
final class KeyImport: ObservableObject {

    enum Source {
        case clipboard, file
    }

    /// A key read and checked, waiting for your decision.
    struct Candidate {
        /// The bytes the preview describes: exactly these are imported.
        let data: Data
        let preview: KeyImportPreview
    }

    struct Failure: Equatable {
        let title: String
        let message: String
    }

    @Published private(set) var candidate: Candidate?
    @Published private(set) var failure: Failure?
    @Published private(set) var isWorking = false

    /// Whether there is something to show when the panel opens again.
    var isPending: Bool { candidate != nil || failure != nil }

    /// Larger than any real key. Keeps a film picked by mistake out of memory.
    private static let maxFileSize = 10_000_000

    typealias PreviewKey = @MainActor (Data) async throws -> KeyImportPreview
    typealias ImportKey = @MainActor (Data, String) async throws -> KeyInfo

    private let previewKey: PreviewKey
    private let importKey: ImportKey
    private var openPanel: NSOpenPanel?

    init(previewKey: @escaping PreviewKey = { try await GPGService.shared.previewKey($0) },
         importKey: @escaping ImportKey = { try await GPGService.shared.importKey($0, fingerprint: $1) }) {
        self.previewKey = previewKey
        self.importKey = importKey
    }

    // MARK: - Reading

    func readClipboard(_ pasteboard: NSPasteboard = .general) async {
        // A file copied in Finder also puts its name on the clipboard as text.
        let files = pasteboard.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true])
        if let files = files as? [URL], let file = files.first {
            guard files.count == 1 else {
                failure = Self.failure(for: GPGXPCError.make(.severalKeys), from: .clipboard)
                return
            }
            await read(file)
            return
        }
        guard let text = pasteboard.string(forType: .string) else {
            failure = Self.failure(for: GPGXPCError.make(.noKey), from: .clipboard)
            return
        }
        await check(Data(text.utf8), from: .clipboard)
    }

    func chooseFile() {
        if let openPanel {
            openPanel.makeKeyAndOrderFront(nil)
            return
        }
        let panel = NSOpenPanel()
        panel.message = "Choose the public key someone sent you."
        panel.prompt = "Open"
        openPanel = panel
        // The panel is held here and not by the view, so it outlives Mail's panel.
        panel.begin { response in
            self.openPanel = nil
            guard response == .OK, let file = panel.url else { return }
            Task { await self.read(file) }
        }
    }

    func read(_ file: URL) async {
        let isScoped = file.startAccessingSecurityScopedResource()
        defer { if isScoped { file.stopAccessingSecurityScopedResource() } }
        do {
            let size = try file.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
            guard size <= Self.maxFileSize else { throw GPGXPCError.make(.noKey) }
            await check(try Data(contentsOf: file), from: .file)
        } catch where GPGXPCError(nsError: error) == .noKey {
            failure = Self.failure(for: error, from: .file)
        } catch {
            failure = Failure(title: "The file can't be read",
                              message: "Nothing was added. \(error.localizedDescription)")
        }
    }

    private func check(_ data: Data, from source: Source) async {
        guard !isWorking else { return }
        isWorking = true
        failure = nil
        defer { isWorking = false }
        do {
            candidate = Candidate(data: data, preview: try await previewKey(data))
        } catch {
            failure = Self.failure(for: error, from: source)
        }
    }

    // MARK: - Deciding

    func confirm() async {
        guard let candidate, !isWorking else { return }
        isWorking = true
        defer { isWorking = false }
        do {
            _ = try await importKey(candidate.data, candidate.preview.key.fingerprint)
        } catch {
            failure = Failure(title: "The key was not imported", message: error.localizedDescription)
        }
        self.candidate = nil
    }

    func cancel() {
        guard !isWorking else { return }
        candidate = nil
    }

    /// The message was seen: called when Manage Keys closes.
    func dismissFailure() {
        failure = nil
    }

    // MARK: - Messages

    static func failure(for error: Error, from source: Source) -> Failure {
        switch (GPGXPCError(nsError: error), source) {
        case (.secretKey, _):
            Failure(title: "This is a secret key",
                    message: "Nothing was added. Ask the sender for their public key, and tell them their "
                        + "secret key was sent to you.")
        case (.severalKeys, _):
            Failure(title: "More than one key",
                    message: "Nothing was added. Import each key by itself, so you can check every one.")
        case (.noKey, .clipboard):
            Failure(title: "No key on the clipboard",
                    message: "Copy the whole block, from “BEGIN PGP PUBLIC KEY BLOCK” to the “END” line, "
                        + "and try again.")
        case (.noKey, .file):
            Failure(title: "No key in this file",
                    message: "Nothing was added. A public key file usually ends in .asc, .gpg or .pgp.")
        default:
            Failure(title: "The key can't be checked",
                    message: "Nothing was added. \(error.localizedDescription)")
        }
    }
}

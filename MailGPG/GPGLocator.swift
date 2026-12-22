//
//  GPGLocator.swift
//  MailGPG
//
//  Created by Marcel Haupt on 17.03.26.
//
import Foundation

enum GPGLocatorError: Error {
    case notFound
}

struct GPGLocator {
    /// Alle bekannten Installationspfade, Reihenfolge ist Priorität
    static let candidatePaths = [
        "/opt/homebrew/bin/gpg",       // Apple Silicon Homebrew
        "/usr/local/bin/gpg",          // Intel Homebrew
        "/usr/local/MacGPG2/bin/gpg",  // GPG Suite
        "/usr/bin/gpg",                // System (selten)
        "/opt/homebrew/bin/gpg2",      // Alternative Namen
        "/usr/local/bin/gpg2",
    ]
    
    /// Findet den ersten verfügbaren GPG-Binary und gibt seinen Pfad zurück
    static func locate() throws -> String {
        for path in candidatePaths {
            if FileManager.default.isExecutableFile(atPath: path) {
                return path
            }
        }
        throw GPGLocatorError.notFound
    }
    
    /// Ruft `gpg --version` auf und gibt die Version zurück — damit testen wir ob es wirklich funktioniert
    static func version(at path: String) throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = ["--version"]
      
        // Xcode Preview-Injektion aus der Umgebung entfernen
        var env = ProcessInfo.processInfo.environment
        env.removeValue(forKey: "DYLD_INSERT_LIBRARIES")
        process.environment = env
        
        let stdoutPipe = Pipe()
        process.standardOutput = stdoutPipe
        process.standardError = FileHandle.nullDevice

        try process.run()
        // Read before waiting: a full pipe would block gpg.
        let stdoutData = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()

        let stdout = String(gpgOutput: stdoutData)
        guard let firstLine = stdout.components(separatedBy: "\n").first(where: { !$0.isEmpty }) else {
            throw GPGLocatorError.notFound
        }
        return firstLine
    }
}

extension String {
    /// Text gpg wrote: a listing, its status file, stderr or its version.
    ///
    /// gpg passes user IDs on as the bytes in the key, and old keys hold
    /// Latin-1 names. A byte that is not UTF-8 becomes U+FFFD; a strict decode
    /// would lose the whole output, every other key and the signature's result
    /// with it. Different bytes become the same U+FFFD, so never match on a
    /// value that holds one (`parseColonOutput` drops such addresses).
    init(gpgOutput data: Data) {
        self.init(decoding: data, as: UTF8.self)
    }
}

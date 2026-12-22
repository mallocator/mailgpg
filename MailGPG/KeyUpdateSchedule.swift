// KeyUpdateSchedule.swift
// MailGPG (host app only)

import Foundation
import Network

/// Runs `GPGServiceImpl.updateCorrespondentKeys` in the background helper.
///
/// It looks every six hours for addresses whose last check is a week old, so a
/// Mac that slept, restarted or was offline catches up soon afterwards; the
/// recorded date per address keeps each to one check a week.
enum KeyUpdateSchedule {

    /// The system picks a quiet moment for each run. Set up once and never
    /// changed; the SDK does not mark it Sendable.
    nonisolated(unsafe) private static let activity: NSBackgroundActivityScheduler = {
        let activity = NSBackgroundActivityScheduler(identifier: "net.pyxzl.mailgpg.key-update")
        activity.repeats = true
        activity.interval = 6 * 60 * 60
        activity.qualityOfService = .background
        return activity
    }()

    static func start() {
        activity.schedule { completion in
            // Offline, every lookup would fail and count as this week's check.
            if isOnline() { GPGServiceImpl().updateCorrespondentKeys() }
            completion(.finished)
        }
    }

    private static func isOnline() -> Bool {
        let monitor = NWPathMonitor()
        defer { monitor.cancel() }
        let known = DispatchSemaphore(value: 0)
        monitor.pathUpdateHandler = { _ in known.signal() }
        monitor.start(queue: DispatchQueue(label: "net.pyxzl.mailgpg.key-update.path"))
        return known.wait(timeout: .now() + 5) == .success && monitor.currentPath.status == .satisfied
    }
}

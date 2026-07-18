//
//  MigrationSyncGate.swift
//  ZcashLightClientKit
//

import Combine
import Foundation

/// The persisted, per-account gate that decides whether ordinary wallet sync must pause for the
/// benefit of an in-flight migration.
///
/// Two independent reasons block sync:
/// 1. **Overdue transfers** — a scheduled transfer is past its send height but not yet broadcast.
///    This is engine-derived (`migrationHasOverdueTransfers`) and passed in as `hasOverdue`.
/// 2. **Privacy buffer** — for a fixed window after each broadcast, sync stays paused so the
///    broadcast is not correlated with a fresh sync. This is the `resumeAt` timestamp persisted here.
///
/// The gate owns only the privacy-buffer half; the overdue half is supplied by the caller (and, for
/// the reactive `blockedStream`, by an injected `overdueProvider`). State lives in an atomically
/// written JSON file, so a `final class` with no mutable in-memory state (beyond the write-once
/// ticker task) is sufficient — no lock is needed and the reactive stream can be read without hopping
/// an actor. A corrupt or missing file reads as "no buffer".
final class MigrationSyncGate: @unchecked Sendable {
    /// The persisted envelope: a schema version plus the epoch-seconds instant at which the privacy
    /// buffer elapses.
    private struct GateState: Codable {
        let version: Int
        let resumeAtEpochSeconds: Double
    }

    private static let currentVersion = 1

    private let fileURL: URL
    private let bufferDuration: TimeInterval
    private let tickInterval: TimeInterval
    private let now: @Sendable () -> Date
    private let overdueProvider: @Sendable () async -> Bool
    private let logger: Logger
    private let blockedSubject: CurrentValueSubject<Bool, Never>
    private var tickerTask: Task<Void, Never>?

    /// Creates a gate rooted at `directory`, scoped to `accountUUID` by file name.
    ///
    /// - Parameters:
    ///   - directory: the general-storage directory the gate file lives in; created if missing.
    ///   - accountUUID: the account this gate governs; encoded into the file name.
    ///   - bufferDuration: how long the privacy buffer keeps sync blocked after each broadcast.
    ///   - tickInterval: how often the reactive stream re-evaluates (time passing alone can flip the
    ///     answer even with no data change). Injectable for tests.
    ///   - now: the clock. Injectable for tests.
    ///   - overdueProvider: supplies the engine's "has overdue transfers" answer for the reactive
    ///     stream; must degrade to `false` (never throw) on failure.
    ///   - logger: sink for the single warning emitted on a corrupt read or a failed write.
    init(
        directory: URL,
        accountUUID: AccountUUID,
        bufferDuration: TimeInterval,
        tickInterval: TimeInterval = 15,
        now: @escaping @Sendable () -> Date = { Date() },
        overdueProvider: @escaping @Sendable () async -> Bool,
        logger: Logger
    ) {
        let url = directory.appendingPathComponent(Self.fileName(accountUUID: accountUUID))
        self.fileURL = url
        self.bufferDuration = bufferDuration
        self.tickInterval = tickInterval
        self.now = now
        self.overdueProvider = overdueProvider
        self.logger = logger

        let fileManager = FileManager.default
        if !fileManager.fileExists(atPath: directory.path) {
            do {
                try fileManager.createDirectory(at: directory, withIntermediateDirectories: true)
            } catch {
                logger.warn("MigrationSyncGate: failed to create storage directory: \(error)")
            }
        }

        // Seed with a best-effort synchronous value (buffer only; the first tick refines it with the
        // real overdue signal) so subscribers get an immediate value.
        let initialResumeAt = Self.readResumeAt(fileURL: url, logger: logger)
        let initialBlocked = Self.isBlocked(now: now(), hasOverdue: false, resumeAt: initialResumeAt)
        self.blockedSubject = CurrentValueSubject(initialBlocked)
        self.tickerTask = nil

        startTicking()
    }

    deinit {
        tickerTask?.cancel()
    }

    /// The account-scoped gate file name, e.g. `migration_sync_gate_<account-uuid-hex>.json`.
    static func fileName(accountUUID: AccountUUID) -> String {
        "migration_sync_gate_\(Data(accountUUID.id).hexEncodedString()).json"
    }

    /// The gate's core predicate: sync is blocked when a transfer is overdue, or while the privacy
    /// buffer has not yet elapsed. Pure, so it is exhaustively table-testable.
    static func isBlocked(now: Date, hasOverdue: Bool, resumeAt: Date?) -> Bool {
        if hasOverdue {
            return true
        }
        guard let resumeAt else {
            return false
        }
        return now < resumeAt
    }

    /// Starts (or restarts) the privacy buffer: persists `resumeAt = now + bufferDuration` and pushes
    /// a fresh value to the reactive stream. Call after every successful migration broadcast.
    func markBroadcast() {
        let resumeAt = now().addingTimeInterval(bufferDuration)
        write(resumeAt: resumeAt)
        recomputeAsync()
    }

    /// The persisted privacy-buffer expiry, or `nil` when the file is missing or corrupt.
    func currentResumeAt() -> Date? {
        Self.readResumeAt(fileURL: fileURL, logger: logger)
    }

    /// Whether sync is currently blocked, combining the supplied `hasOverdue` with the persisted
    /// privacy buffer. Never throws.
    func currentlyBlocked(hasOverdue: Bool) -> Bool {
        Self.isBlocked(now: now(), hasOverdue: hasOverdue, resumeAt: currentResumeAt())
    }

    /// A stream of the blocked flag: emits the current value on subscribe, re-evaluates every
    /// `tickInterval` and after every ``markBroadcast()``, and collapses consecutive duplicates.
    var blockedStream: AnyPublisher<Bool, Never> {
        blockedSubject.removeDuplicates().eraseToAnyPublisher()
    }

    // MARK: - Private

    private func startTicking() {
        tickerTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else {
                    return
                }
                await self.recompute()
                try? await Task.sleep(nanoseconds: UInt64(self.tickInterval * 1_000_000_000))
            }
        }
    }

    private func recomputeAsync() {
        Task { [weak self] in
            await self?.recompute()
        }
    }

    private func recompute() async {
        let hasOverdue = await overdueProvider()
        let blocked = Self.isBlocked(now: now(), hasOverdue: hasOverdue, resumeAt: currentResumeAt())
        blockedSubject.send(blocked)
    }

    private func write(resumeAt: Date) {
        do {
            let state = GateState(version: Self.currentVersion, resumeAtEpochSeconds: resumeAt.timeIntervalSince1970)
            let data = try JSONEncoder().encode(state)
            try data.write(to: fileURL, options: .atomic)
        } catch {
            logger.warn("MigrationSyncGate: failed to persist sync-gate state: \(error)")
        }
    }

    private static func readResumeAt(fileURL: URL, logger: Logger) -> Date? {
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            return nil
        }

        do {
            let data = try Data(contentsOf: fileURL)
            let state = try JSONDecoder().decode(GateState.self, from: data)
            return Date(timeIntervalSince1970: state.resumeAtEpochSeconds)
        } catch {
            logger.warn("MigrationSyncGate: ignoring corrupt sync-gate file: \(error)")
            return nil
        }
    }
}

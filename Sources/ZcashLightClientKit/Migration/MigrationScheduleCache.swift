//
//  MigrationScheduleCache.swift
//  ZcashLightClientKit
//

import Foundation

/// On-disk cache of the confirmed ``MigrationSchedule`` for one account.
///
/// The engine has no "give me the schedule the user confirmed" query at the pinned revision, so the
/// app-facing layer keeps its own copy: `signAndStoreMigrationSchedule` / `storeSignedSchedulePCZTs`
/// write it, `storedSchedule()` and `rescheduleOverdueTransfer()` read it, and the invalidity-recovery
/// paths clear it. State lives entirely in the file (writes are atomic), so this is a stateless value
/// with no in-memory cache to keep coherent.
struct MigrationScheduleCache {
    /// The persisted envelope. Versioned so the on-disk format can evolve without silently
    /// mis-decoding an older payload.
    private struct Envelope: Codable {
        let version: Int
        let schedule: MigrationSchedule
    }

    private static let currentVersion = 1

    private let fileURL: URL
    private let logger: Logger

    /// Creates a cache rooted at `directory`, scoped to `accountUUID` by file name.
    ///
    /// - Parameters:
    ///   - directory: the general-storage directory the cache file lives in; created if missing.
    ///   - accountUUID: the account whose schedule this cache holds; encoded into the file name.
    ///   - logger: sink for the single warning emitted on a corrupt read or a failed write.
    init(directory: URL, accountUUID: AccountUUID, logger: Logger) {
        self.fileURL = directory.appendingPathComponent(Self.fileName(accountUUID: accountUUID))
        self.logger = logger

        let fileManager = FileManager.default
        if !fileManager.fileExists(atPath: directory.path) {
            do {
                try fileManager.createDirectory(at: directory, withIntermediateDirectories: true)
            } catch {
                logger.warn("MigrationScheduleCache: failed to create storage directory: \(error)")
            }
        }
    }

    /// The account-scoped cache file name, e.g. `migration_schedule_cache_<account-uuid-hex>.json`.
    static func fileName(accountUUID: AccountUUID) -> String {
        "migration_schedule_cache_\(Data(accountUUID.id).hexEncodedString()).json"
    }

    /// Persists `schedule`, replacing any previously cached one. A write failure is logged and
    /// swallowed: the engine is the source of truth, so a stale/absent cache must never fail the
    /// operation that produced the schedule.
    func store(_ schedule: MigrationSchedule) {
        do {
            let envelope = Envelope(version: Self.currentVersion, schedule: schedule)
            let data = try JSONEncoder().encode(envelope)
            try data.write(to: fileURL, options: .atomic)
        } catch {
            logger.warn("MigrationScheduleCache: failed to store schedule: \(error)")
        }
    }

    /// The cached schedule, or `nil` when there is none. A missing file is the normal "nothing
    /// cached" case and is silent; a present-but-undecodable file is corrupt — it logs one warning
    /// and returns `nil`. Never throws.
    func load() -> MigrationSchedule? {
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            return nil
        }

        do {
            let data = try Data(contentsOf: fileURL)
            let envelope = try JSONDecoder().decode(Envelope.self, from: data)
            return envelope.schedule
        } catch {
            logger.warn("MigrationScheduleCache: ignoring corrupt schedule cache: \(error)")
            return nil
        }
    }

    /// Removes the cached schedule. A missing file is not an error; any other failure is logged and
    /// swallowed.
    func clear() {
        let fileManager = FileManager.default
        guard fileManager.fileExists(atPath: fileURL.path) else {
            return
        }

        do {
            try fileManager.removeItem(at: fileURL)
        } catch {
            logger.warn("MigrationScheduleCache: failed to clear schedule cache: \(error)")
        }
    }
}

//
//  OrchardMigration.swift
//  ZcashLightClientKit
//

import Combine
import Foundation

/// Per-broadcast network-privacy options for a migration transfer.
///
/// Independent of the app's global Tor toggle and of the synchronizer's networking: each migration
/// broadcast decides for itself whether to use Tor and which endpoint to hit.
///
/// - Note: Not declared `Sendable` because it stores a `LightWalletEndpoint`, which the pinned SDK
///   does not (yet) declare `Sendable`. Under this package's Swift 5.6 minimal concurrency checking
///   that is a non-issue; it should gain `Sendable` once the core endpoint type does.
public struct MigrationNetworkPrivacyOptions: Equatable {
    /// Whether to broadcast over the dedicated migration Tor client. When `true`, the broadcast is
    /// fail-closed: if Tor cannot be established it throws rather than falling back to a direct
    /// connection (see ``MigrationBroadcaster``).
    public let useTor: Bool

    /// The endpoint to submit to, overriding the migration's configured default when non-`nil`. A
    /// typed endpoint (an iOS-specific choice; the Android SDK passes a `host:port` string).
    public let submissionEndpoint: LightWalletEndpoint?

    /// Creates network-privacy options.
    public init(useTor: Bool, submissionEndpoint: LightWalletEndpoint? = nil) {
        self.useTor = useTor
        self.submissionEndpoint = submissionEndpoint
    }
}

/// The public, app-facing entry point for driving an Orchard -> Ironwood pool migration for one
/// account.
///
/// `OrchardMigration` is deliberately independent of ``Synchronizer``: the app needs
/// ``isSyncBlocked()`` *before* any synchronizer exists (it gates whether sync should run at all), so
/// this type resolves everything from the wallet's data-db path and holds its own Rust backend rather
/// than borrowing the synchronizer's. One instance is bound to one account
/// (``Config/accountUUID``).
///
/// It composes four collaborators: the migration welding (the Rust engine surface), a fail-closed
/// ``MigrationBroadcaster``, a persisted ``MigrationSyncGate`` (the 10-minute post-broadcast privacy
/// buffer plus the overdue-transfer block), and a ``MigrationScheduleCache`` (the confirmed schedule,
/// which the engine cannot re-derive at the pinned revision).
public actor OrchardMigration {
    /// The immutable configuration an ``OrchardMigration`` is built from.
    ///
    /// Beyond the migration's own inputs, this carries the paths the underlying `ZcashRustBackend`
    /// initializer requires. Migration signing itself needs no Sapling parameter files (the
    /// Orchard/Ironwood proving keys are internal to the Rust crate); `spendParamsURL` /
    /// `outputParamsURL` / `fsBlockDbRoot` exist purely because the shared backend initializer
    /// demands them, and are otherwise unused by the migration flow.
    ///
    /// - Note: Not declared `Sendable`. It holds `ZcashNetwork`, `LightWalletEndpoint`, and
    ///   `Initializer.LoggingPolicy` — none of which the pinned SDK declares `Sendable`, and
    ///   `LoggingPolicy.custom(Logger)` cannot be (a `Logger` is a non-`Sendable` reference). The
    ///   conformance is not needed: a `Config` only flows through this actor's synchronous
    ///   (nonisolated) initializer, never across an isolation boundary.
    public struct Config {
        /// The wallet's data database — the migration engine's entire persisted state lives here.
        public let dataDbURL: URL
        /// Filesystem root of the compact-block cache. Pass-through: required by the backend
        /// initializer, unused by migration.
        public let fsBlockDbRoot: URL
        /// Sapling spend-parameters file. Pass-through: required by the backend initializer, unused
        /// by migration signing.
        public let spendParamsURL: URL
        /// Sapling output-parameters file. Pass-through: required by the backend initializer, unused
        /// by migration signing.
        public let outputParamsURL: URL
        /// The network this wallet is on.
        public let network: ZcashNetwork
        /// The account this migration is bound to.
        public let accountUUID: AccountUUID
        /// The main Tor directory; the dedicated migration Tor client is provisioned in its
        /// `migration_tor` subdirectory.
        public let torDirURL: URL
        /// Directory for the SDK's general storage; the sync-gate and schedule-cache files live here.
        public let generalStorageURL: URL
        /// The default endpoint migration transfers are submitted to when
        /// ``MigrationNetworkPrivacyOptions/submissionEndpoint`` is not set.
        public let defaultSubmissionEndpoint: LightWalletEndpoint
        /// The logging policy, mirroring ``Initializer``'s.
        public let loggingPolicy: Initializer.LoggingPolicy

        /// Creates a configuration.
        ///
        /// - Parameters:
        ///   - dataDbURL: the wallet's data database.
        ///   - fsBlockDbRoot: compact-block cache root (pass-through for the backend initializer).
        ///   - spendParamsURL: Sapling spend params (pass-through for the backend initializer).
        ///   - outputParamsURL: Sapling output params (pass-through for the backend initializer).
        ///   - network: the wallet's network.
        ///   - accountUUID: the account this migration is bound to.
        ///   - torDirURL: the main Tor directory.
        ///   - generalStorageURL: directory for the sync-gate and schedule-cache files.
        ///   - defaultSubmissionEndpoint: default submission endpoint.
        ///   - loggingPolicy: the logging policy.
        public init(
            dataDbURL: URL,
            fsBlockDbRoot: URL,
            spendParamsURL: URL,
            outputParamsURL: URL,
            network: ZcashNetwork,
            accountUUID: AccountUUID,
            torDirURL: URL,
            generalStorageURL: URL,
            defaultSubmissionEndpoint: LightWalletEndpoint,
            loggingPolicy: Initializer.LoggingPolicy = Initializer.LoggingPolicy.default(.debug)
        ) {
            self.dataDbURL = dataDbURL
            self.fsBlockDbRoot = fsBlockDbRoot
            self.spendParamsURL = spendParamsURL
            self.outputParamsURL = outputParamsURL
            self.network = network
            self.accountUUID = accountUUID
            self.torDirURL = torDirURL
            self.generalStorageURL = generalStorageURL
            self.defaultSubmissionEndpoint = defaultSubmissionEndpoint
            self.loggingPolicy = loggingPolicy
        }
    }

    /// The post-broadcast privacy buffer: how long sync stays paused after a migration broadcast so
    /// the broadcast is not correlated with a fresh sync. A fixed production value.
    public static let privacySyncBufferDuration: TimeInterval = 600

    /// The NU6.3 (Ironwood) activation height for `networkType`, or `nil` when NU6.3 is unset for
    /// that network. Stateless — no database access, and safe to call before constructing an
    /// ``OrchardMigration`` (e.g. to gate migration availability/UI on whether the chain has reached
    /// activation).
    ///
    /// - Note: Also returns `nil` for a network id outside `{testnet, mainnet}` (e.g. `.regtest`),
    ///   which has no fixed NU6.3 height; callers are expected to pass `.testnet`/`.mainnet`.
    public static func ironwoodActivationHeight(for networkType: NetworkType) -> BlockHeight? {
        ZcashRustBackend.ironwoodActivationHeight(networkType: networkType)
    }

    private let welding: ZcashRustBackendWelding
    private let accountUUID: AccountUUID
    private let defaultSubmissionEndpoint: LightWalletEndpoint
    private let broadcaster: any MigrationBroadcasting
    private let syncGate: MigrationSyncGate
    private let scheduleCache: MigrationScheduleCache
    private let logger: Logger

    /// Creates an `OrchardMigration` from `config`, building its own Rust backend, broadcaster,
    /// sync gate, and schedule cache.
    public init(config: Config) {
        let logger = OrchardMigration.makeLogger(from: config.loggingPolicy)
        let welding = ZcashRustBackend(
            dbData: config.dataDbURL,
            fsBlockDbRoot: config.fsBlockDbRoot,
            spendParamsPath: config.spendParamsURL,
            outputParamsPath: config.outputParamsURL,
            networkType: config.network.networkType,
            logLevel: OrchardMigration.makeRustLogging(from: config.loggingPolicy),
            // Migration welding calls are data-db operations that never consult these flags; the
            // dedicated broadcaster owns all migration networking.
            sdkFlags: SDKFlags(torEnabled: false, exchangeRateEnabled: false)
        )
        let accountUUID = config.accountUUID

        self.welding = welding
        self.accountUUID = accountUUID
        self.defaultSubmissionEndpoint = config.defaultSubmissionEndpoint
        self.logger = logger
        self.broadcaster = MigrationBroadcaster(torDirURL: config.torDirURL, logger: logger)
        self.scheduleCache = MigrationScheduleCache(
            directory: config.generalStorageURL,
            accountUUID: accountUUID,
            logger: logger
        )
        self.syncGate = MigrationSyncGate(
            directory: config.generalStorageURL,
            accountUUID: accountUUID,
            bufferDuration: OrchardMigration.privacySyncBufferDuration,
            overdueProvider: {
                // Degrade to "not overdue" on any engine error so the reactive gate never crashes.
                (try? await welding.migrationHasOverdueTransfers(for: accountUUID)) ?? false
            },
            logger: logger
        )
    }

    /// Injecting initializer for tests: supply the welding, broadcaster, sync gate (with its test
    /// clock/ticker), schedule cache, and logger directly.
    init(
        welding: ZcashRustBackendWelding,
        accountUUID: AccountUUID,
        defaultSubmissionEndpoint: LightWalletEndpoint,
        broadcaster: any MigrationBroadcasting,
        syncGate: MigrationSyncGate,
        scheduleCache: MigrationScheduleCache,
        logger: Logger
    ) {
        self.welding = welding
        self.accountUUID = accountUUID
        self.defaultSubmissionEndpoint = defaultSubmissionEndpoint
        self.broadcaster = broadcaster
        self.syncGate = syncGate
        self.scheduleCache = scheduleCache
        self.logger = logger
    }

    // MARK: - State

    /// The current Orchard -> Ironwood migration state. Also the reconciliation hub: call it on
    /// launch and after every migration operation.
    public func migrationState() async throws -> MigrationState {
        try await welding.migrationState(for: accountUUID)
    }

    /// Live migration progress, or `nil` when no migration is in progress.
    public func migrationProgress() async throws -> MigrationProgress? {
        try await welding.migrationProgress(for: accountUUID)
    }

    // MARK: - Note splitting

    /// Whether the account's Orchard notes must be split before migration.
    ///
    /// - Note: Requires at least one completed sync. On a wallet that has never completed a sync (no
    ///   chain tip known) this throws rather than returning `false`.
    public func isNoteSplitNeeded() async throws -> Bool {
        try await welding.migrationIsNoteSplitNeeded(for: accountUUID)
    }

    /// The optimal note split for the spendable Orchard balance.
    public func prepareNoteSplit() async throws -> NoteSplitProposal {
        try await welding.migrationPrepareNoteSplit(for: accountUUID)
    }

    /// Signs, extracts, broadcasts, and records the note-split transaction, returning the broadcast
    /// outcome.
    ///
    /// Composition: sign the split, extract the broadcast bytes, broadcast once, record the mapped
    /// result, and — only on success — start the privacy buffer. A transport failure or a server
    /// rejection is *returned* as a ``MigrationTransferResult`` (and recorded first); only a
    /// pre-broadcast failure throws (a signing error, or ``ZcashError/migrationTorUnavailable`` when
    /// `options.useTor` is set and Tor cannot be established).
    public func submitNoteSplit(
        proposal: NoteSplitProposal,
        usk: UnifiedSpendingKey,
        options: MigrationNetworkPrivacyOptions
    ) async throws -> MigrationTransferResult {
        let prepared = try await welding.migrationSignNoteSplit(proposal: proposal, usk: usk, for: accountUUID)
        return try await broadcastAndRecord(prepared: prepared, options: options)
    }

    // MARK: - Migration proposal

    /// The full migration schedule for the spendable Orchard balance. When `includeResidual` is
    /// `true` and a worthwhile residual exists, one extra transfer for it is appended.
    public func proposeMigrationTransfers(includeResidual: Bool = false) async throws -> MigrationSchedule {
        try await welding.migrationProposeTransfers(includeResidual: includeResidual, for: accountUUID)
    }

    /// Proposes the immediate (single-transaction) migration: sweeps the whole spendable Orchard
    /// balance into one Ironwood output, executable now.
    public func proposeImmediateMigration() async throws -> MigrationSchedule {
        try await welding.migrationProposeImmediateTransfers(for: accountUUID)
    }

    /// The leftover Orchard balance a migration would not cross, when large enough to be worth
    /// offering the user a choice about; `nil` when there is no such residual.
    ///
    /// - Note: Requires at least one completed sync. On a wallet that has never completed a sync (no
    ///   chain tip known) this throws rather than returning `nil`.
    public func residualAfterMigration() async throws -> Zatoshi? {
        try await welding.migrationResidualAfterMigration(for: accountUUID)
    }

    /// Pre-signs and persists every transfer in `schedule`, and caches the confirmed schedule so the
    /// app can later re-read it (e.g. to reschedule) without re-deriving it from the engine.
    public func signAndStoreMigrationSchedule(_ schedule: MigrationSchedule, usk: UnifiedSpendingKey) async throws {
        try await welding.migrationSignAndStoreSchedule(schedule, usk: usk, for: accountUUID)
        scheduleCache.store(schedule)
    }

    // MARK: - Background execution

    /// Whether a sync is required before the next transfer can proceed.
    public func isSyncRequiredBeforeNextTransfer() async throws -> Bool {
        try await welding.migrationIsSyncRequired(for: accountUUID)
    }

    /// Broadcasts the next height-due transfer, or returns `nil` when nothing is currently due.
    ///
    /// Composition mirrors ``submitNoteSplit(proposal:usk:options:)``: fetch the next due transfer
    /// (nil ⇒ return nil, leaving the gate untouched), extract, broadcast once, record the mapped
    /// result, and start the privacy buffer only on success. Transport/rejection outcomes are
    /// returned (recorded first); only pre-broadcast failures throw.
    ///
    /// - Important: This method must be called only in a session that does **not** also sync. The
    ///   sync-XOR-broadcast contract is the caller's to honor; the SDK enforces only the 10-minute
    ///   privacy gate (see ``isSyncBlocked()``), not the mutual exclusion itself.
    /// - Note: Immediately after ``storeSignedNoteSplitPCZT(_:)``, the engine treats the pending note
    ///   split as the next due transfer, so this method broadcasts that split first — it keeps
    ///   returning the split's prepared transfer until the split is reported broadcast, and only then
    ///   advances to the scheduled transfers.
    public func executeNextPendingTransfer(options: MigrationNetworkPrivacyOptions) async throws -> MigrationTransferResult? {
        guard let prepared = try await welding.migrationNextDueTransfer(for: accountUUID) else {
            return nil
        }
        return try await broadcastAndRecord(prepared: prepared, options: options)
    }

    // MARK: - Sync coordination

    /// Whether ordinary wallet sync should currently be paused for this migration.
    ///
    /// `true` when a transfer is overdue **or** the post-broadcast privacy buffer has not yet
    /// elapsed. The overdue query is engine-backed; if it throws, this degrades to the persisted
    /// gate-file (privacy-buffer) state rather than crashing the app's sync gating.
    ///
    /// - Note: The gate is per-account (by file name). An app running several migrating accounts must
    ///   consult each account's `OrchardMigration`; this instance answers only for its bound account.
    public func isSyncBlocked() async -> Bool {
        let hasOverdue = (try? await welding.migrationHasOverdueTransfers(for: accountUUID)) ?? false
        return syncGate.currentlyBlocked(hasOverdue: hasOverdue)
    }

    /// A stream of ``isSyncBlocked()``: emits the current value on subscribe, re-evaluates every 15 s
    /// and after every broadcast, and collapses consecutive duplicates.
    ///
    /// `nonisolated` so sync-gating UI/logic can subscribe without awaiting the actor; it is backed by
    /// the internally synchronized ``MigrationSyncGate``.
    public nonisolated var syncBlockedStream: AnyPublisher<Bool, Never> {
        syncGate.blockedStream
    }

    // MARK: - On-launch reconciliation

    /// Whether any scheduled transfer is past its send height but not yet broadcast.
    public func hasOverdueTransfers() async throws -> Bool {
        try await welding.migrationHasOverdueTransfers(for: accountUUID)
    }

    /// Whether the migration is in an invalid state (spendable Orchard remains but no scheduled
    /// transfer covers it).
    public func hasInvalidTransfers() async throws -> Bool {
        try await welding.migrationHasInvalidTransfers(for: accountUUID)
    }

    /// The next pending transfer proposal for an overdue migration, or `nil` when there is none.
    ///
    /// Local-only, with no engine mutation (Android parity): the next pending proposal is derived
    /// from the cached schedule at `progress.completedTransfers`. The app re-arms its background
    /// execution window from the returned proposal's `nextExecutableAfterHeight`. iOS derives this
    /// from the cache because the engine has no pending-proposal query at the pinned revision.
    /// Non-throwing: any engine or cache failure yields `nil`.
    public func rescheduleOverdueTransfer() async -> MigrationTransferProposal? {
        guard let schedule = scheduleCache.load() else {
            return nil
        }
        let progress = (try? await welding.migrationProgress(for: accountUUID)).flatMap { $0 }
        guard let progress else {
            return nil
        }
        return OrchardMigration.nextPendingProposal(schedule: schedule, completedTransfers: progress.completedTransfers)
    }

    // MARK: - Invalidity recovery

    /// Re-evaluates the remaining spendable Orchard balance and returns a fresh schedule, invalidating
    /// the cached one first.
    ///
    /// The old plan is no longer valid, so the cache is cleared at the start; the follow-up
    /// ``signAndStoreMigrationSchedule(_:usk:)`` (or PCZT store) re-populates it with the new plan.
    /// `includeResidual` should match the choice made when the schedule being restarted was first
    /// proposed.
    public func restartCurrentMigrationStep(includeResidual: Bool = false) async throws -> MigrationSchedule {
        scheduleCache.clear()
        return try await welding.migrationRestartStep(includeResidual: includeResidual, for: accountUUID)
    }

    /// Re-proposes at a fresh anchor and re-signs the active run's scheduled transfers; returns the
    /// number refreshed.
    ///
    /// Unlike ``restartCurrentMigrationStep(includeResidual:)``, this re-signs the *same* logical plan
    /// (only the anchor moves) and returns a count rather than a schedule, so the cache is left
    /// untouched. As a result the cached proposals' heights may be stale until the next
    /// ``signAndStoreMigrationSchedule(_:usk:)`` overwrites them; callers relying on precise cached
    /// heights should re-propose and re-sign. `includeResidual` should match the schedule's original
    /// choice.
    public func refreshStaleTransfers(usk: UnifiedSpendingKey, includeResidual: Bool = false) async throws -> UInt32 {
        try await welding.migrationRefreshStaleTransfers(usk: usk, includeResidual: includeResidual, for: accountUUID)
    }

    /// The cached confirmed schedule, or `nil` when none is cached (or the cache is corrupt).
    /// Non-throwing.
    public func storedSchedule() async -> MigrationSchedule? {
        scheduleCache.load()
    }

    // MARK: - External signing (PCZT)

    /// Builds the note-split transaction as an unsigned, proven PCZT for an external signer.
    public func createUnsignedNoteSplitPCZT() async throws -> Data {
        try await welding.migrationCreateUnsignedNoteSplitPczt(for: accountUUID)
    }

    /// Accepts the externally signed note-split PCZT and returns the broadcastable prepared transfer.
    public func storeSignedNoteSplitPCZT(_ pczt: Data) async throws -> PreparedMigrationTransfer {
        try await welding.migrationStoreSignedNoteSplitPczt(pczt, for: accountUUID)
    }

    /// Builds one unsigned, proven PCZT per transfer of `schedule` for an external signer.
    public func createUnsignedTransferPCZTs(for schedule: MigrationSchedule) async throws -> [MigrationUnsignedTransferPczt] {
        try await welding.migrationCreateUnsignedTransferPczts(for: schedule, for: accountUUID)
    }

    /// Accepts the full set of externally signed transfer PCZTs (all-or-nothing) and, on success,
    /// caches the committed schedule so it can later be re-read without re-deriving it.
    public func storeSignedSchedulePCZTs(_ signed: [MigrationSignedTransferPczt], schedule: MigrationSchedule) async throws {
        try await welding.migrationStoreSignedSchedulePczts(signed, for: accountUUID)
        scheduleCache.store(schedule)
    }

    // MARK: - Pure helpers

    /// Derives the next pending transfer proposal from a (possibly absent) cached schedule and the
    /// number of transfers already completed: `schedule.transfers[completedTransfers]` when in range,
    /// otherwise `nil` (plan complete, or nothing cached). Pure, so it is unit-tested directly.
    static func nextPendingProposal(schedule: MigrationSchedule?, completedTransfers: Int) -> MigrationTransferProposal? {
        guard let schedule, completedTransfers >= 0, completedTransfers < schedule.transfers.count else {
            return nil
        }
        return schedule.transfers[completedTransfers]
    }

    // MARK: - Private

    /// Shared broadcast/record composition for a prepared transfer: extract the broadcast bytes,
    /// broadcast once to the resolved endpoint, record the mapped result, and start the privacy
    /// buffer only on success. Transport/rejection outcomes return a recorded result; only
    /// pre-broadcast failures throw.
    private func broadcastAndRecord(
        prepared: PreparedMigrationTransfer,
        options: MigrationNetworkPrivacyOptions
    ) async throws -> MigrationTransferResult {
        let rawTransaction = try await welding.migrationExtractBroadcastTx(pczt: prepared.pczt, for: accountUUID)
        let endpoint = MigrationBroadcaster.resolveEndpoint(options: options, default: defaultSubmissionEndpoint)
        let outcome = try await broadcaster.broadcast(
            rawTransaction: rawTransaction,
            to: endpoint,
            useTor: options.useTor
        )
        let result = MigrationBroadcaster.map(outcome: outcome, successTxId: prepared.txid.toHexStringTxId())
        try await welding.migrationRecordTransferResult(transferId: prepared.id, result: result, for: accountUUID)
        if case MigrationTransferResult.success = result {
            syncGate.markBroadcast()
        }
        return result
    }

    private static func makeLogger(from loggingPolicy: Initializer.LoggingPolicy) -> Logger {
        switch loggingPolicy {
        case let .default(logLevel):
            return OSLogger(logLevel: logLevel, category: "migrationLogs")
        case let .custom(customLogger):
            return customLogger
        case .noLogging:
            return NullLogger()
        }
    }

    private static func makeRustLogging(from loggingPolicy: Initializer.LoggingPolicy) -> RustLogging {
        switch loggingPolicy {
        case .default(let logLevel):
            return OrchardMigration.rustLogging(for: logLevel)
        case .custom(let customLogger):
            guard let logLevel = customLogger.maxLogLevel() else {
                return RustLogging.off
            }
            return OrchardMigration.rustLogging(for: logLevel)
        case .noLogging:
            return RustLogging.off
        }
    }

    private static func rustLogging(for logLevel: OSLogger.LogLevel) -> RustLogging {
        switch logLevel {
        case .debug:
            return RustLogging.debug
        case .info, .event:
            return RustLogging.info
        case .warning:
            return RustLogging.warn
        case .error:
            return RustLogging.error
        }
    }
}

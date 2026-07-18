//
//  MigrationTestDoubles.swift
//  TestUtils
//

import Foundation
@testable import ZcashLightClientKit

/// A mutable clock for injecting deterministic time into `MigrationSyncGate` under test. Shared by
/// every migration test file that needs a controllable `now` (previously duplicated verbatim between
/// `MigrationLogicTests` and `OrchardMigrationCompositionTests`); promoted here following this
/// directory's `SubmissionTestDoubles.swift` precedent.
final class TestClock: @unchecked Sendable {
    var now: Date

    init(_ now: Date) {
        self.now = now
    }
}

/// A ``MigrationBroadcasting`` fake whose outcome (or thrown error) is scripted by the test, and
/// which records every call's `(endpoint, useTor)` so tests can assert broadcaster single-endpoint
/// discipline.
///
/// Subsumes the narrower always-throw doubles that used to be duplicated per file
/// (`MigrationLogicTests.FailClosedBroadcaster`, `MigrationFFITests.UnusedBroadcaster`, both of which
/// only ever threw `migrationTorUnavailable` and exposed a plain call counter): script
/// `.throwing(ZcashError.migrationTorUnavailable)` for the same always-fails-closed behavior, and
/// read `receivedCalls.count` in place of their `broadcastCallCount`.
final class ScriptedBroadcaster: MigrationBroadcasting {
    enum Script {
        case outcome(MigrationBroadcastOutcome)
        case throwing(Error)
    }

    private(set) var receivedCalls: [(endpoint: LightWalletEndpoint, useTor: Bool)] = []
    var onBroadcast: (() -> Void)?
    private let script: Script

    init(script: Script) {
        self.script = script
    }

    func broadcast(
        rawTransaction: Data,
        to endpoint: LightWalletEndpoint,
        useTor: Bool
    ) async throws -> MigrationBroadcastOutcome {
        receivedCalls.append((endpoint: endpoint, useTor: useTor))
        onBroadcast?()
        switch script {
        case .outcome(let outcome):
            return outcome
        case .throwing(let error):
            throw error
        }
    }
}

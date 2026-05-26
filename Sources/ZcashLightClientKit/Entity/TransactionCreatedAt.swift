//
//  TransactionCreatedAt.swift
//  ZcashLightClientKit
//

import Foundation

extension ZcashTransaction.Overview {
    static func createdAtTimeInterval(from rawValue: String?) -> TimeInterval? {
        guard let rawValue else {
            return nil
        }

        let normalized = rawValue.replacingFirstOccurrence(of: " ", with: "T")
        if let date = Self.createdAtFormatterWithFractionalSeconds.date(from: normalized) {
            return date.timeIntervalSince1970
        }
        if let date = Self.createdAtFormatter.date(from: normalized) {
            return date.timeIntervalSince1970
        }

        return nil
    }

    private static let createdAtFormatterWithFractionalSeconds: ISO8601DateFormatter = {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter
    }()

    private static let createdAtFormatter: ISO8601DateFormatter = {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return formatter
    }()
}

private extension String {
    func replacingFirstOccurrence(of target: String, with replacement: String) -> String {
        guard let range = range(of: target) else {
            return self
        }

        return replacingCharacters(in: range, with: replacement)
    }
}

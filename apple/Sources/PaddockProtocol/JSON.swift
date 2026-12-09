import Foundation

/// JSON coding configured for the Paddock wire format (RFC 3339 dates, with or
/// without fractional seconds; Go emits up to nanosecond precision).
public enum PaddockJSON {
    public static func makeDecoder() -> JSONDecoder {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .custom { decoder in
            let c = try decoder.singleValueContainer()
            let s = try c.decode(String.self)
            guard let date = PaddockDate.parse(s) else {
                throw DecodingError.dataCorruptedError(in: c, debugDescription: "invalid RFC 3339 date: \(s)")
            }
            return date
        }
        return d
    }

    public static func makeEncoder() -> JSONEncoder {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .custom { date, encoder in
            var c = encoder.singleValueContainer()
            try c.encode(PaddockDate.format(date))
        }
        e.outputFormatting = [.sortedKeys]
        return e
    }
}

public enum PaddockDate {
    /// Parses RFC 3339 ("2026-12-07T22:00:00Z", "…00.123456789Z", "…00-06:00").
    public static func parse(_ s: String) -> Date? {
        var base = s
        var fraction = 0.0
        if let dot = s.firstIndex(of: ".") {
            var end = s.index(after: dot)
            while end < s.endIndex, s[end].isASCII, s[end].isNumber { end = s.index(after: end) }
            let digits = s[s.index(after: dot)..<end]
            guard !digits.isEmpty else { return nil }
            fraction = Double("0." + digits) ?? 0
            base = String(s[..<dot]) + String(s[end...])
        }
        guard let d = try? Date(base, strategy: Date.ISO8601FormatStyle()) else { return nil }
        return d.addingTimeInterval(fraction)
    }

    public static func format(_ date: Date) -> String {
        let whole = date.timeIntervalSince1970.rounded(.down)
        let fraction = date.timeIntervalSince1970 - whole
        if fraction < 0.0005 {
            return Date(timeIntervalSince1970: whole).formatted(Date.ISO8601FormatStyle())
        }
        return date.formatted(Date.ISO8601FormatStyle(includingFractionalSeconds: true))
    }
}

/// An arbitrary JSON value (for kind-specific command args).
public enum JSONValue: Codable, Sendable, Hashable {
    case null
    case bool(Bool)
    case number(Double)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    public init(from decoder: any Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() { self = .null }
        else if let b = try? c.decode(Bool.self) { self = .bool(b) }
        else if let n = try? c.decode(Double.self) { self = .number(n) }
        else if let s = try? c.decode(String.self) { self = .string(s) }
        else if let a = try? c.decode([JSONValue].self) { self = .array(a) }
        else { self = .object(try c.decode([String: JSONValue].self)) }
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .null: try c.encodeNil()
        case .bool(let b): try c.encode(b)
        case .number(let n): try c.encode(n)
        case .string(let s): try c.encode(s)
        case .array(let a): try c.encode(a)
        case .object(let o): try c.encode(o)
        }
    }
}

/// Decodes unknown raw values to a fallback case instead of failing, so an
/// older admin app keeps working when the hub adds a new state.
public protocol LenientStringEnum: RawRepresentable, Codable, Sendable, Hashable, CaseIterable where RawValue == String {
    static var unknownCase: Self { get }
}

extension LenientStringEnum {
    public init(from decoder: any Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = Self(rawValue: raw) ?? Self.unknownCase
    }
}

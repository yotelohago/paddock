import Foundation

/// JSON coding configured for the Paddock wire format (RFC 3339 dates written
/// the way Go writes them; see `PaddockDate`).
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

/// RFC 3339 dates as Go writes them (`time.Time` JSON, i.e. RFC3339Nano):
/// UTC with a `Z`, and the fractional seconds only when non-zero, with trailing
/// zeros dropped ("…00Z", "…00.25Z", "…00.004Z", "…00.123456Z").
///
/// A `Date` is a `Double`, about 0.1 µs apart in this century, so it can't
/// hold Go's nanoseconds: `format` rounds to the microsecond. Every date Go
/// sends with up to six fractional digits (the hub keeps milliseconds, macOS
/// clocks give microseconds) comes back as the same string; a nanosecond one
/// comes back rounded to the nearest microsecond. The vectors in
/// protocol/fixtures/dates pin this for both Go and Swift.
public enum PaddockDate {
    /// Parses RFC 3339 strictly, in the protocol's profile: "2026-12-07T22:00:00Z",
    /// "…00.123456789Z", "…00-06:00". Upper-case T and Z, seconds always, 1 to 9
    /// fraction digits, real calendar dates (no leap second), and an offset of Z or
    /// ±hh:mm up to 23:59. Anything else is nil (protocol/fixtures/dates/rfc3339.json).
    public static func parse(_ s: String) -> Date? {
        let b = Array(s.utf8)
        // "YYYY-MM-DDTHH:MM:SS", then the fraction and the offset.
        guard b.count >= 20 else { return nil }
        func number(_ from: Int, _ count: Int) -> Int? {
            guard from + count <= b.count else { return nil }
            var v = 0
            for c in b[from..<(from + count)] {
                guard c >= 0x30, c <= 0x39 else { return nil }
                v = v * 10 + Int(c - 0x30)
            }
            return v
        }
        func at(_ i: Int, _ c: Unicode.Scalar) -> Bool { i < b.count && b[i] == UInt8(ascii: c) }
        guard let year = number(0, 4), at(4, "-"), let month = number(5, 2), at(7, "-"), let day = number(8, 2),
              at(10, "T"), let hour = number(11, 2), at(13, ":"), let minute = number(14, 2), at(16, ":"),
              let second = number(17, 2),
              (1...12).contains(month), day >= 1, day <= daysIn(month, of: year), hour < 24, minute < 60, second < 60
        else { return nil }
        var i = 19
        var fraction = 0.0
        if at(i, ".") {
            var end = i + 1
            while end < b.count, b[end] >= 0x30, b[end] <= 0x39 { end += 1 }
            guard (1...9).contains(end - i - 1) else { return nil }
            fraction = Double("0." + String(decoding: b[(i + 1)..<end], as: UTF8.self)) ?? 0
            i = end
        }
        var offset = 0
        if at(i, "Z") {
            i += 1
        } else if at(i, "+") || at(i, "-") {
            guard let oh = number(i + 1, 2), at(i + 3, ":"), let om = number(i + 4, 2), oh < 24, om < 60 else { return nil }
            offset = (oh * 60 + om) * 60 * (at(i, "-") ? -1 : 1)
            i += 6
        } else {
            return nil
        }
        guard i == b.count else { return nil }
        let unix = daysSince1970(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second - offset
        // One rounding: the whole seconds are exact, the fraction is added once.
        return Date(timeIntervalSinceReferenceDate: Double(unix - 978_307_200) + fraction)
    }

    private static func daysIn(_ month: Int, of year: Int) -> Int {
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
        return [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1]
    }

    /// Days from 1970-01-01 in the proleptic Gregorian calendar (as Go's time package counts).
    private static func daysSince1970(_ year: Int, _ month: Int, _ day: Int) -> Int {
        let y = month <= 2 ? year - 1 : year
        let era = (y >= 0 ? y : y - 399) / 400
        let yoe = y - era * 400
        let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy
        return era * 146_097 + doe - 719_468
    }

    public static func format(_ date: Date) -> String {
        // Split on the reference date (fewer bits used than since 1970), then
        // round the fraction to whole microseconds, carrying into the seconds.
        let t = date.timeIntervalSinceReferenceDate
        var whole = t.rounded(.down)
        var micros = Int(((t - whole) * 1_000_000).rounded())
        if micros == 1_000_000 {
            whole += 1
            micros = 0
        }
        let seconds = Date(timeIntervalSinceReferenceDate: whole).formatted(Date.ISO8601FormatStyle())
        guard micros > 0, seconds.hasSuffix("Z") else { return seconds }
        var digits = String(micros)
        digits = String(repeating: "0", count: 6 - digits.count) + digits
        while digits.hasSuffix("0") { digits.removeLast() }
        return seconds.dropLast() + "." + digits + "Z"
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

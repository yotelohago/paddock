import Foundation

// Temperatures and fans (heartbeat.thermal), public IP and approximate
// location (inventory.publicNetwork, opt-in), and Wake-on-LAN.

/// Temperatures (degrees Celsius) and fans the OS exposes without extra permissions.
public struct Thermal: Codable, Sendable, Hashable {
    /// The hottest CPU / GPU sensor.
    public var cpuTemp: Double?
    public var gpuTemp: Double?
    public var sensors: [ThermalSensor]?
    public var fans: [Fan]?
    public init(cpuTemp: Double? = nil, gpuTemp: Double? = nil, sensors: [ThermalSensor]? = nil, fans: [Fan]? = nil) {
        self.cpuTemp = cpuTemp; self.gpuTemp = gpuTemp; self.sensors = sensors; self.fans = fans
    }
    public var isEmpty: Bool { cpuTemp == nil && gpuTemp == nil && (sensors ?? []).isEmpty && (fans ?? []).isEmpty }
}

public struct ThermalSensor: Codable, Sendable, Hashable, Identifiable {
    public var name: String
    public var celsius: Double
    public var id: String { name }
    public init(name: String, celsius: Double) { self.name = name; self.celsius = celsius }
}

public struct Fan: Codable, Sendable, Hashable, Identifiable {
    public var name: String
    public var rpm: Double
    public var minRpm: Double?
    public var maxRpm: Double?
    public var id: String { name }
    public init(name: String, rpm: Double, minRpm: Double? = nil, maxRpm: Double? = nil) {
        self.name = name; self.rpm = rpm; self.minRpm = minRpm; self.maxRpm = maxRpm
    }
}

/// A machine's public address and approximate location, as the geolocation
/// service (`source`, ipapi.co) reported it. Only while the hub setting is on.
public struct PublicNetwork: Codable, Sendable, Hashable {
    public static let source = "ipapi.co"
    public var ipv4: String?
    public var ipv6: String?
    public var city: String?
    public var region: String?
    public var country: String?
    public var countryCode: String?
    public var latitude: Double?
    public var longitude: Double?
    public var asn: String?
    public var org: String?
    public var timezone: String?
    public var checkedAt: Date
    public var source: String
    /// The last lookup failed (the rest is the previous answer).
    public var error: String?

    public init(ipv4: String? = nil, ipv6: String? = nil, city: String? = nil, region: String? = nil, country: String? = nil,
                countryCode: String? = nil, latitude: Double? = nil, longitude: Double? = nil, asn: String? = nil, org: String? = nil,
                timezone: String? = nil, checkedAt: Date, source: String = PublicNetwork.source, error: String? = nil) {
        self.ipv4 = ipv4; self.ipv6 = ipv6; self.city = city; self.region = region; self.country = country
        self.countryCode = countryCode; self.latitude = latitude; self.longitude = longitude; self.asn = asn; self.org = org
        self.timezone = timezone; self.checkedAt = checkedAt; self.source = source; self.error = error
    }

    /// Both coordinates, when the service gave them.
    public var hasCoordinates: Bool { latitude != nil && longitude != nil }
    /// "City, Region, Country" without empty parts or a region that repeats the city.
    public var placeText: String? {
        var parts: [String] = []
        for p in [city, region, country ?? countryCode] {
            if let p, !p.isEmpty, !parts.contains(p) { parts.append(p) }
        }
        return parts.isEmpty ? nil : parts.joined(separator: ", ")
    }
}

/// Args of a signed wakeOnLan command (wakeOnLanArgs.schema.json).
public struct WakeOnLanArgs: Codable, Sendable, Hashable {
    public var mac: String
    public var broadcast: String
    public var port: Int?
    public init(mac: String, broadcast: String, port: Int? = nil) { self.mac = mac; self.broadcast = broadcast; self.port = port }
}

/// GET /api/v1/wake-relays: the machine's MACs and the agents that can wake it.
public struct WakeRelays: Codable, Sendable, Hashable {
    public var targets: [WakeTarget]
    public var relays: [WakeRelay]
    public init(targets: [WakeTarget], relays: [WakeRelay]) { self.targets = targets; self.relays = relays }
}

public struct WakeTarget: Codable, Sendable, Hashable, Identifiable {
    public var interface: String
    public var mac: String
    public var ipv4: String?
    public var primary: Bool?
    public var id: String { mac }
    public init(interface: String, mac: String, ipv4: String? = nil, primary: Bool? = nil) {
        self.interface = interface; self.mac = mac; self.ipv4 = ipv4; self.primary = primary
    }
}

public struct WakeRelay: Codable, Sendable, Hashable, Identifiable {
    public var machineId: String
    public var name: String
    public var interface: String
    /// With prefix: 192.0.2.20/24.
    public var address: String
    public var broadcast: String
    public var sameSubnet: Bool
    public var id: String { machineId + "/" + interface }
    public init(machineId: String, name: String, interface: String, address: String, broadcast: String, sameSubnet: Bool) {
        self.machineId = machineId; self.name = name; self.interface = interface; self.address = address
        self.broadcast = broadcast; self.sameSubnet = sameSubnet
    }
}

public enum WakeOnLan {
    /// The agent's rules, checked before signing: 48-bit, one separator,
    /// not all-zero, broadcast or multicast. Returns aa:bb:cc:dd:ee:ff.
    public static func normalizedMAC(_ s: String) -> String? {
        let t = s.trimmingCharacters(in: .whitespaces)
        guard t.count == 17 else { return nil }
        let chars = Array(t)
        let sep = chars[2]
        guard sep == ":" || sep == "-" else { return nil }
        var bytes: [UInt8] = []
        for i in 0..<6 {
            if i > 0, chars[i * 3 - 1] != sep { return nil }
            guard let b = UInt8(String(chars[i * 3...i * 3 + 1]), radix: 16) else { return nil }
            bytes.append(b)
        }
        if bytes.allSatisfy({ $0 == 0 }) || bytes.allSatisfy({ $0 == 0xff }) || bytes[0] & 1 == 1 { return nil }
        return bytes.map { String(format: "%02x", $0) }.joined(separator: ":")
    }

    /// Why a MAC is refused, for the UI.
    public static func macProblem(_ s: String) -> String? {
        let t = s.trimmingCharacters(in: .whitespaces)
        if t.isEmpty { return "Enter the MAC address (aa:bb:cc:dd:ee:ff)." }
        return normalizedMAC(t) == nil ? "Not a network card's MAC address: use aa:bb:cc:dd:ee:ff (not all zeros, broadcast or multicast)." : nil
    }
}

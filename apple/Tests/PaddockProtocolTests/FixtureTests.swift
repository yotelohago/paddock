import Foundation
import XCTest
@testable import PaddockProtocol

/// Contract tests: every fixture in protocol/fixtures must decode, and
/// re-encoding must not drop any field (null and absent are treated as equal).
final class FixtureTests: XCTestCase {
    static let fixtures = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("protocol/fixtures")

    func files(_ dir: String) throws -> [URL] {
        let urls = try FileManager.default.contentsOfDirectory(at: Self.fixtures.appendingPathComponent(dir), includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "json" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
        XCTAssertFalse(urls.isEmpty, "no fixtures in \(dir)")
        return urls
    }

    func testEveryWSFixture() throws {
        for url in try files("ws") {
            let data = try Data(contentsOf: url)
            let env = try decode(Envelope.self, data, url)
            if case .unknown(let t) = env.message { XCTFail("\(url.lastPathComponent): unknown type \(t)") }
            XCTAssertTrue(url.lastPathComponent.hasPrefix(env.type + "."), "\(url.lastPathComponent) holds \(env.type)")
            try assertRoundTrip(env, data, url)
        }
    }

    func testEveryHTTPFixture() throws {
        for url in try files("http") {
            let data = try Data(contentsOf: url)
            switch url.lastPathComponent.split(separator: ".").first.map(String.init) {
            case "enrollRequest": try assertRoundTrip(try decode(EnrollRequest.self, data, url), data, url)
            case "enrollResponse": try assertRoundTrip(try decode(EnrollResponse.self, data, url), data, url)
            case "enrollmentTokenRequest": try assertRoundTrip(try decode(EnrollmentTokenRequest.self, data, url), data, url)
            case "enrollmentTokenResponse": try assertRoundTrip(try decode(EnrollmentTokenResponse.self, data, url), data, url)
            case "enrollmentTokenInfo": try assertRoundTrip(try decode(EnrollmentTokenInfo.self, data, url), data, url)
            case "machine": try assertRoundTrip(try decode(Machine.self, data, url), data, url)
            case "machineDetail": try assertRoundTrip(try decode(MachineDetail.self, data, url), data, url)
            case "statusEvent": try assertRoundTrip(try decode(StatusEvent.self, data, url), data, url)
            case "agentConfig": try assertRoundTrip(try decode(AgentConfig.self, data, url), data, url)
            case "hubSettings": try assertRoundTrip(try decode(HubSettings.self, data, url), data, url)
            case "adminKey": try assertRoundTrip(try decode(AdminKey.self, data, url), data, url)
            case "pairRequest": try assertRoundTrip(try decode(PairRequest.self, data, url), data, url)
            case "pairResponse": try assertRoundTrip(try decode(PairResponse.self, data, url), data, url)
            case "pairingCodeRequest": try assertRoundTrip(try decode(PairingCodeRequest.self, data, url), data, url)
            case "pairingCode": try assertRoundTrip(try decode(PairingCode.self, data, url), data, url)
            case "commandRecord": try assertRoundTrip(try decode(CommandRecord.self, data, url), data, url)
            case "commandDetail": try assertRoundTrip(try decode(CommandDetail.self, data, url), data, url)
            case "commandsRequest": try assertRoundTrip(try decode(CommandsRequest.self, data, url), data, url)
            case "commandsResponse": try assertRoundTrip(try decode(CommandsResponse.self, data, url), data, url)
            case "auditEntry": try assertRoundTrip(try decode(AuditEntry.self, data, url), data, url)
            case "mergeRequest": try assertRoundTrip(try decode(MergeRequest.self, data, url), data, url)
            case "tailscaleStatus": try assertRoundTrip(try decode(TailscaleStatus.self, data, url), data, url)
            case "tailscaleDisableRequest": try assertRoundTrip(try decode(TailscaleDisableRequest.self, data, url), data, url)
            case "alarmRule": try assertRoundTrip(try decode(AlarmRule.self, data, url), data, url)
            case "alarmRuleRequest": try assertRoundTrip(try decode(AlarmRuleRequest.self, data, url), data, url)
            case "alarm": try assertRoundTrip(try decode(Alarm.self, data, url), data, url)
            case "alarmActionRequest": try assertRoundTrip(try decode(AlarmActionRequest.self, data, url), data, url)
            case "alarmEvent": try assertRoundTrip(try decode(AlarmEvent.self, data, url), data, url)
            case "adminDevices": try assertRoundTrip(try decode(AdminDevices.self, data, url), data, url)
            case "keySets": try assertRoundTrip(try decode(KeySets.self, data, url), data, url)
            case "notifySettings": try assertRoundTrip(try decode(NotifySettings.self, data, url), data, url)
            case "notifyTestRequest": try assertRoundTrip(try decode(NotifyTestRequest.self, data, url), data, url)
            case "notifyTestResult": try assertRoundTrip(try decode(NotifyTestResult.self, data, url), data, url)
            case "notifyRequest": try assertRoundTrip(try decode(NotifyRequest.self, data, url), data, url)
            case "notifyResponse": try assertRoundTrip(try decode(NotifyResponse.self, data, url), data, url)
            case "notification": try assertRoundTrip(try decode(PostedNotification.self, data, url), data, url)
            case "notifyTokenRequest": try assertRoundTrip(try decode(NotifyTokenRequest.self, data, url), data, url)
            case "liveWatchRequest": try assertRoundTrip(try decode(LiveWatchRequest.self, data, url), data, url)
            case "liveWatchResponse": try assertRoundTrip(try decode(LiveWatchResponse.self, data, url), data, url)
            case "trafficWatchRequest": try assertRoundTrip(try decode(TrafficWatchRequest.self, data, url), data, url)
            case "trafficWatchResponse": try assertRoundTrip(try decode(TrafficWatchResponse.self, data, url), data, url)
            case "trafficHistory": try assertRoundTrip(try decode(TrafficHistory.self, data, url), data, url)
            case "metricsHistory": try assertRoundTrip(try decode(MetricsHistory.self, data, url), data, url)
            case "processList": try assertRoundTrip(try decode(ProcessList.self, data, url), data, url)
            case "containerResponse": try assertRoundTrip(try decode(ContainerResponse.self, data, url), data, url)
            case "containerArgs": try assertRoundTrip(try decode(ContainerArgs.self, data, url), data, url)
            case "containerEngine": try assertRoundTrip(try decode(ContainerEngine.self, data, url), data, url)
            case "loadTestStartRequest": try assertRoundTrip(try decode(LoadTestStartRequest.self, data, url), data, url)
            case "loadTest": try assertRoundTrip(try decode(LoadTest.self, data, url), data, url)
            case "loadTestList": try assertRoundTrip(try decode(LoadTestList.self, data, url), data, url)
            case "loadTestReport": try assertRoundTrip(try decode(LoadTestReport.self, data, url), data, url)
            case "loadTestSamples": try assertRoundTrip(try decode(LoadTestSamples.self, data, url), data, url)
            case "softwareMatch": try assertRoundTrip(try decode(SoftwareMatch.self, data, url), data, url)
            case "awsSettings": try assertRoundTrip(try decode(AWSSettings.self, data, url), data, url)
            case "awsStatus": try assertRoundTrip(try decode(AWSStatus.self, data, url), data, url)
            case "awsCredentialsRequest": try assertRoundTrip(try decode(AWSCredentialsRequest.self, data, url), data, url)
            case "secretPayload": try assertRoundTrip(try decode(SecretPayload.self, data, url), data, url)
            case "secretsRequest": try assertRoundTrip(try decode(SecretsRequest.self, data, url), data, url)
            case "secretAssignment": try assertRoundTrip(try decode(SecretAssignment.self, data, url), data, url)
            case "mcpToken": try assertRoundTrip(try decode(MCPToken.self, data, url), data, url)
            case "mcpTokenRequest": try assertRoundTrip(try decode(MCPTokenRequest.self, data, url), data, url)
            case "mcpTokenCreated": try assertRoundTrip(try decode(MCPTokenCreated.self, data, url), data, url)
            case "proposal": try assertRoundTrip(try decode(Proposal.self, data, url), data, url)
            case "vaultFile": try assertRoundTrip(try decode(VaultFile.self, data, url), data, url)
            case "backupRequest": try assertRoundTrip(try decode(BackupRequest.self, data, url), data, url)
            case "vaultHistory": try assertRoundTrip(try decode(VaultHistory.self, data, url), data, url)
            case "vaultRollbackRequest": try assertRoundTrip(try decode(VaultRollbackRequest.self, data, url), data, url)
            case "updateAgentArgs": try assertRoundTrip(try decode(UpdateAgentArgs.self, data, url), data, url)
            case "agentInstall": try assertRoundTrip(try decode(AgentInstall.self, data, url), data, url)
            case "wakeOnLanArgs": try assertRoundTrip(try decode(WakeOnLanArgs.self, data, url), data, url)
            case "noSleepArgs": try assertRoundTrip(try decode(NoSleepArgs.self, data, url), data, url)
            case "powerSettingsArgs": try assertRoundTrip(try decode(PowerSettingsArgs.self, data, url), data, url)
            case "wakeRelays": try assertRoundTrip(try decode(WakeRelays.self, data, url), data, url)
            case "proposalRejection": try assertRoundTrip(try decode(ProposalRejection.self, data, url), data, url)
            case "hubInfo": try assertRoundTrip(try decode(HubInfo.self, data, url), data, url)
            case let name: XCTFail("no Swift type for http fixture \(name ?? "?")")
            }
        }
    }

    func testDates() throws {
        let cases: [(String, TimeInterval)] = [
            ("2026-12-07T22:00:00Z", 1_796_680_800),
            ("2026-12-07T22:00:00.250Z", 1_796_680_800.25),
            ("2026-12-07T22:00:00.123456789Z", 1_796_680_800.123456789),
            ("2026-12-07T16:00:00-06:00", 1_796_680_800),
        ]
        for (s, want) in cases {
            let d = try XCTUnwrap(PaddockDate.parse(s), s)
            XCTAssertEqual(d.timeIntervalSince1970, want, accuracy: 0.000_01, s)
        }
        XCTAssertNil(PaddockDate.parse("yesterday"))
        XCTAssertNil(PaddockDate.parse("2026-12-07T22:00:00.Z"))
        XCTAssertEqual(PaddockDate.format(Date(timeIntervalSince1970: 1_796_680_800)), "2026-12-07T22:00:00Z")
        // Milliseconds that aren't exact in binary must not be truncated (.004 → .003).
        XCTAssertEqual(PaddockDate.format(Date(timeIntervalSince1970: 1_796_680_800.004)), "2026-12-07T22:00:00.004Z")
        XCTAssertEqual(PaddockDate.format(Date(timeIntervalSince1970: 1_796_680_800.0004)), "2026-12-07T22:00:00.0004Z")
        XCTAssertEqual(PaddockDate.format(Date(timeIntervalSince1970: 1_796_680_800.123456)), "2026-12-07T22:00:00.123456Z")
    }

    /// The RFC 3339 vectors shared with the Go tests: Swift writes each date
    /// back exactly as Go does, or, below a microsecond, as the vector's
    /// "swift" form (the Go time rounded to the microsecond).
    func testDateVectors() throws {
        struct Vectors: Decodable {
            struct Vector: Decodable { let `in`: String; let go: String; let swift: String? }
            struct Reject: Decodable { let `in`: String; let why: String }
            let vectors: [Vector]
            let reject: [Reject]
        }
        let url = Self.fixtures.appendingPathComponent("dates/rfc3339.json")
        let f = try JSONDecoder().decode(Vectors.self, from: Data(contentsOf: url))
        XCTAssertFalse(f.vectors.isEmpty)
        for v in f.vectors {
            let d = try XCTUnwrap(PaddockDate.parse(v.in), v.in)
            let want = v.swift ?? v.go
            XCTAssertEqual(PaddockDate.format(d), want, v.in)
            // Writing and reading again is stable.
            XCTAssertEqual(PaddockDate.format(try XCTUnwrap(PaddockDate.parse(want))), want, v.in)
            // And through the JSON coders.
            let encoded = try PaddockJSON.makeEncoder().encode([d])
            XCTAssertEqual(String(decoding: encoded, as: UTF8.self), "[\"\(want)\"]", v.in)
            XCTAssertEqual(try PaddockJSON.makeDecoder().decode([Date].self, from: encoded), [PaddockDate.parse(want)!], v.in)
            if v.swift == nil { XCTAssertEqual(PaddockDate.parse(want), d, "exact round trip: \(v.in)") }
        }
        // Strict RFC 3339: every reject string is refused, by the parser and by the JSON decoder.
        XCTAssertFalse(f.reject.isEmpty)
        for r in f.reject {
            XCTAssertNil(PaddockDate.parse(r.in), "\(r.in): \(r.why)")
            let json = try JSONEncoder().encode([r.in])
            XCTAssertThrowsError(try PaddockJSON.makeDecoder().decode([Date].self, from: json), "\(r.in): \(r.why)")
        }
    }

    /// Windows exit codes are unsigned 32-bit (0xC0000005 is 3221225477): kept whole.
    func testWindowsExitCode() throws {
        let want = 3_221_225_477
        let ws = Self.fixtures.appendingPathComponent("ws")
        var url = ws.appendingPathComponent("commandResult.windows-crash.json")
        guard case .commandResult(let r) = try decode(Envelope.self, Data(contentsOf: url), url).message else {
            return XCTFail("not a commandResult")
        }
        XCTAssertEqual(r.exitCode, want)
        url = ws.appendingPathComponent("command.result.windows-crash.json")
        guard case .commandResultEvent(let e) = try decode(Envelope.self, Data(contentsOf: url), url).message else {
            return XCTFail("not a command.result")
        }
        XCTAssertEqual(e.command.exitCode, want)
        url = Self.fixtures.appendingPathComponent("http/commandRecord.windows-crash.json")
        XCTAssertEqual(try decode(CommandRecord.self, Data(contentsOf: url), url).exitCode, want)
    }

    /// Hub addresses (SPEC §4.3): in welcome, in their own message and in GET /api/v1/hub, most portable first.
    func testHubAddresses() throws {
        let ws = Self.fixtures.appendingPathComponent("ws")
        var url = ws.appendingPathComponent("welcome.addresses.json")
        guard case .welcome(let w) = try decode(Envelope.self, Data(contentsOf: url), url).message else { return XCTFail("not a welcome") }
        XCTAssertEqual(w.hubAddresses?.map(\.kind), [.publicURL, .tailnet, .lan, .lan])
        url = ws.appendingPathComponent("welcome.json")
        guard case .welcome(let old) = try decode(Envelope.self, Data(contentsOf: url), url).message else { return XCTFail("not a welcome") }
        XCTAssertNil(old.hubAddresses, "older hubs send none")
        url = ws.appendingPathComponent("hubAddresses.json")
        guard case .hubAddresses(let u) = try decode(Envelope.self, Data(contentsOf: url), url).message else { return XCTFail("not hubAddresses") }
        XCTAssertEqual(u.addresses.first, HubAddress(url: "https://paddock-hub.tailnet-example.ts.net:47800", kind: .tailnet))
        XCTAssertLessThanOrEqual(u.addresses.count, HubAddressesUpdate.maxCount)
        url = Self.fixtures.appendingPathComponent("http/hubInfo.json")
        XCTAssertEqual(try decode(HubInfo.self, Data(contentsOf: url), url).addresses?.first?.kind, .publicURL)
        url = Self.fixtures.appendingPathComponent("http/hubInfo.older-hub.json")
        XCTAssertNil(try decode(HubInfo.self, Data(contentsOf: url), url).addresses)
    }

    /// The hub's name (SPEC §9): in hub settings, GET /api/v1/hub and hub.changed; absent from older hubs.
    func testHubName() throws {
        func http<T: Decodable>(_ name: String, _: T.Type) throws -> T {
            let url = Self.fixtures.appendingPathComponent("http/\(name).json")
            return try decode(T.self, Data(contentsOf: url), url)
        }
        XCTAssertEqual(try http("hubInfo", HubInfo.self).name, "Home Lab")
        XCTAssertNil(try http("hubInfo.older-hub", HubInfo.self).name)
        XCTAssertNil(try http("hubInfo.pending", HubInfo.self).name)
        XCTAssertEqual(try http("hubSettings.named", HubSettings.self).name, "Home Lab")
        XCTAssertNil(try http("hubSettings", HubSettings.self).name)
        // A save without a name leaves it out, so the hub keeps the one it has.
        let body = try JSONSerialization.jsonObject(with: PaddockJSON.makeEncoder().encode(HubSettings(unresponsiveAfterSec: 45, offlineAfterSec: 120, disconnectGraceSec: 3))) as? [String: Any]
        XCTAssertNil(body?["name"])
        for (file, want) in [("hub.changed", "Home Lab"), ("hub.changed.cleared", "")] {
            let url = Self.fixtures.appendingPathComponent("ws/\(file).json")
            guard case .hubChanged(let e) = try decode(Envelope.self, Data(contentsOf: url), url).message else { return XCTFail(file) }
            XCTAssertEqual(e.name, want)
        }
        let unknown = try PaddockJSON.makeDecoder().decode(HubAddress.self, from: Data(#"{"url":"https://hub.example","kind":"satellite"}"#.utf8))
        XCTAssertEqual(unknown.kind, .unknown)
    }

    func testUnknownEnumValuesDoNotFail() throws {
        let json = #"{"machineId":"m","from":"hibernating","to":"online","at":"2026-12-07T22:00:00Z","reason":"x"}"#
        let e = try PaddockJSON.makeDecoder().decode(StatusEvent.self, from: Data(json.utf8))
        XCTAssertEqual(e.from, .unknown)
        XCTAssertEqual(e.to, .online)
    }

    // MARK: helpers

    func decode<T: Decodable>(_: T.Type, _ data: Data, _ url: URL) throws -> T {
        do { return try PaddockJSON.makeDecoder().decode(T.self, from: data) } catch {
            XCTFail("\(url.lastPathComponent): \(error)")
            throw error
        }
    }

    func assertRoundTrip<T: Encodable>(_ value: T, _ original: Data, _ url: URL) throws {
        let encoded = try PaddockJSON.makeEncoder().encode(value)
        let a = try JSONSerialization.jsonObject(with: original)
        let b = try JSONSerialization.jsonObject(with: encoded)
        if let diff = Self.diff(a, b, path: "") {
            XCTFail("\(url.lastPathComponent): field lost or changed on re-encode at \(diff)")
        }
    }

    /// Returns the first differing path, treating null == absent and comparing dates by instant
    /// (to the microsecond a `Date` keeps: "…00.120Z" and "…00.12Z" are equal).
    static func diff(_ a: Any?, _ b: Any?, path: String) -> String? {
        let a = a is NSNull ? nil : a, b = b is NSNull ? nil : b
        switch (a, b) {
        case (nil, nil): return nil
        case let (x as [String: Any], y as [String: Any]):
            for k in Set(x.keys).union(y.keys).sorted() {
                if let d = diff(x[k], y[k], path: path + "." + k) { return d }
            }
            return nil
        case let (x as [Any], y as [Any]):
            guard x.count == y.count else { return path + " (count)" }
            for (i, (p, q)) in zip(x, y).enumerated() { if let d = diff(p, q, path: "\(path)[\(i)]") { return d } }
            return nil
        case let (x as String, y as String):
            if x == y { return nil }
            if let dx = PaddockDate.parse(x), let dy = PaddockDate.parse(y), abs(dx.timeIntervalSince(dy)) < 0.000_000_5 { return nil }
            return path
        case let (x as NSNumber, y as NSNumber):
            return x == y ? nil : path
        default:
            return path
        }
    }
}

final class NetHWTests: XCTestCase {
    func testMACValidation() {
        XCTAssertEqual(WakeOnLan.normalizedMAC("A4-FC-14-00-00-02"), "a4:fc:14:00:00:02")
        XCTAssertEqual(WakeOnLan.normalizedMAC(" 02:00:5e:10:00:01 "), "02:00:5e:10:00:01")
        for bad in ["", "a4:fc:14:00:00", "a4:fc-14:00:00:02", "zz:fc:14:00:00:02", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01"] {
            XCTAssertNil(WakeOnLan.normalizedMAC(bad), bad)
            XCTAssertNotNil(WakeOnLan.macProblem(bad), bad)
        }
    }

    func testPlaceText() {
        let p = PublicNetwork(city: "Springfield", region: "Springfield", country: "Exampleland", checkedAt: .now)
        XCTAssertEqual(p.placeText, "Springfield, Exampleland")
        XCTAssertNil(PublicNetwork(checkedAt: .now).placeText)
    }
}

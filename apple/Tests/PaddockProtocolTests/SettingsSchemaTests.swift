import Foundation
import PaddockProtocol
import XCTest

/// The admin app's settings forms must match protocol/schema exactly
/// (titles, help text, ranges, defaults, units), like Go's validation does.
final class SettingsSchemaTests: XCTestCase {
    static let schemaDir = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("protocol/schema")

    func check(_ file: String, _ fields: [SettingField], textKeys: [String] = []) throws {
        let data = try Data(contentsOf: Self.schemaDir.appendingPathComponent(file))
        let schema = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        let props = schema["properties"] as! [String: [String: Any]]
        let ints = props.filter { $0.value["type"] as? String == "integer" }
        XCTAssertEqual(Set(ints.keys), Set(fields.map(\.key)), file)
        for f in fields {
            let p = try XCTUnwrap(props[f.key], f.key)
            XCTAssertEqual(p["title"] as? String, f.title, f.key)
            XCTAssertEqual(p["description"] as? String, f.help, f.key)
            XCTAssertEqual(p["minimum"] as? Int, f.min, f.key)
            XCTAssertEqual(p["maximum"] as? Int, f.max, f.key)
            XCTAssertEqual(p["default"] as? Int, f.defaultValue, f.key)
            XCTAssertEqual(p["x-unit"] as? String, f.unit, f.key)
            XCTAssertEqual((p["x-display"] as? Int) ?? 1, f.display, f.key)
        }
        for key in textKeys {
            let entry = try XCTUnwrap(SettingsSchema.agentUsers.first { $0.key == key })
            XCTAssertEqual(props[key]?["title"] as? String, entry.title)
            XCTAssertEqual(props[key]?["description"] as? String, entry.help)
        }
    }

    func testAgentConfigFields() throws {
        try check("agentConfig.schema.json", SettingsSchema.agent, textKeys: ["limaUser", "brewUser"])
    }

    func testHubSettingsFields() throws {
        try check("hubSettings.schema.json", SettingsSchema.hub)
    }

    func testDisplayScaling() {
        let inv = SettingsSchema.agent.first { $0.key == "inventoryIntervalSec" }!
        XCTAssertEqual(inv.shown(21600), 6)
        XCTAssertEqual(inv.stored(6), 21600)
        XCTAssertEqual(inv.shownRange, 1...168)
    }
}

import Foundation
import XCTest
@testable import PaddockSigning

/// The verification code matches the shared fixture (Go and Kotlin check the same file).
final class VerificationCodeTests: XCTestCase {
    struct Fixture: Decodable {
        struct Case: Decodable { var hubId: String; var publicKey: String; var code: String; var display: String }
        var type: String
        var cases: [Case]
    }

    func testFixture() throws {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("protocol/fixtures/roles/verification-codes.json")
        let f = try JSONDecoder().decode(Fixture.self, from: Data(contentsOf: url))
        XCTAssertEqual(f.type, VerificationCode.type)
        XCTAssertFalse(f.cases.isEmpty)
        for c in f.cases {
            let got = VerificationCode.of(publicKey: c.publicKey, hubId: c.hubId)
            XCTAssertEqual(got ?? "", c.code, "\(c.hubId) \(c.publicKey.prefix(12))")
            XCTAssertEqual(got.map(VerificationCode.display) ?? "", c.display)
        }
    }
}

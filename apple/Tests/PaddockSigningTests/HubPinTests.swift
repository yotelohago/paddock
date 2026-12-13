import Foundation
import PaddockSigning
import Security
import XCTest

final class HubPinTests: XCTestCase {
    static let dir = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("protocol/fixtures/tls")

    /// Same certificate and fingerprint the Go hub/agent tests use.
    func testFingerprintMatchesGo() throws {
        let pem = try String(contentsOf: Self.dir.appendingPathComponent("hub-cert.pem"), encoding: .utf8)
        let b64 = pem.split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()
        let cert = try XCTUnwrap(SecCertificateCreateWithData(nil, Data(base64Encoded: b64)! as CFData))
        struct F: Decodable { var fingerprint: String; var pinPart: String }
        let f = try JSONDecoder().decode(F.self, from: Data(contentsOf: Self.dir.appendingPathComponent("hub-cert.json")))
        XCTAssertEqual(HubPin.fingerprint(of: cert), f.fingerprint)
        XCTAssertEqual(HubPin.pinPart(f.fingerprint), f.pinPart)
    }

    /// An RSA corporate certificate: same fingerprint as Go (sha256 of PKCS#1).
    func testRSAFingerprintMatchesGo() throws {
        let pem = try String(contentsOf: Self.dir.appendingPathComponent("corp-cert.pem"), encoding: .utf8)
        let b64 = pem.split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()
        let cert = try XCTUnwrap(SecCertificateCreateWithData(nil, Data(base64Encoded: b64)! as CFData))
        struct F: Decodable { var fingerprint: String }
        let f = try JSONDecoder().decode(F.self, from: Data(contentsOf: Self.dir.appendingPathComponent("corp-cert.json")))
        XCTAssertEqual(HubPin.fingerprint(of: cert), f.fingerprint)
    }

    func testPinPartVectorsMatchGo() {
        XCTAssertEqual(HubPin.pinPart("0000000000" + String(repeating: "f", count: 54)), "00000000")
        XCTAssertEqual(HubPin.pinPart("ffffffffff" + String(repeating: "0", count: 54)), "ZZZZZZZZ")
        XCTAssertEqual(HubPin.pinPart("SHA256:FFFFFFFFFF"), "ZZZZZZZZ")
    }

    func testCodes() {
        let (secret, pin) = HubPin.splitCode("7kq4-m2xd gzwx-xcy3")
        XCTAssertEqual(secret, "7KQ4M2XD")
        XCTAssertEqual(pin, "GZWXXCY3")
        XCTAssertNil(HubPin.splitCode("WVPC-K1TX").pin)
        XCTAssertEqual(HubPin.normalizeCode("o-i-l-u"), "011V")
        XCTAssertEqual(HubPin.grouped("87f9deb3c35b12fb6b80c57600aa126daa6f01b5"), "87f9 deb3 c35b 12fb 6b80 c576 00aa 126d")
    }
}

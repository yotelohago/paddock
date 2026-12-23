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
        struct F: Decodable { var fingerprint: String }
        let f = try JSONDecoder().decode(F.self, from: Data(contentsOf: Self.dir.appendingPathComponent("hub-cert.json")))
        XCTAssertEqual(HubPin.fingerprint(of: cert), f.fingerprint)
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

    /// The shared vectors (Go's auth.PinPart checks the same file).
    func testPinPartVectorsMatchGo() throws {
        struct Case: Decodable { var fingerprint: String; var secret: String; var pin: String; var code: String }
        struct F: Decodable { var cases: [Case] }
        let f = try JSONDecoder().decode(F.self, from: Data(contentsOf: Self.dir.appendingPathComponent("pairing-pins.json")))
        XCTAssertFalse(f.cases.isEmpty)
        for c in f.cases {
            XCTAssertEqual(HubPin.pinPart(fingerprint: c.fingerprint, secret: c.secret), c.pin, c.code)
            let (secret, pin) = HubPin.splitCode(c.code)
            XCTAssertEqual(secret, c.secret, c.code)
            XCTAssertEqual(pin, c.pin, c.code)
            XCTAssertTrue(HubPin.codeMatches(c.code, fingerprint: c.fingerprint), c.code)
        }
        let fp = f.cases[0].fingerprint
        // Not the fingerprint's prefix (the old derivation), and nothing from a prefix.
        XCTAssertNotEqual(HubPin.pinPart(fingerprint: fp, secret: f.cases[0].secret), "JQMPFET1")
        XCTAssertNil(HubPin.pinPart(fingerprint: String(fp.prefix(16)), secret: f.cases[0].secret))
        XCTAssertFalse(HubPin.codeMatches("7KQ4-M2XD", fingerprint: fp), "a code without a pin half")
        XCTAssertFalse(HubPin.codeMatches(f.cases[0].code, fingerprint: String(repeating: "0", count: 64)), "another key")
    }

    func testPairingURLs() {
        XCTAssertTrue(HubPin.pairingURLAllowed(URL(string: "https://hub.example.com:8443")!))
        XCTAssertTrue(HubPin.pairingURLAllowed(URL(string: "http://127.0.0.1:8080")!))
        XCTAssertTrue(HubPin.pairingURLAllowed(URL(string: "http://localhost:8080")!))
        XCTAssertTrue(HubPin.pairingURLAllowed(URL(string: "http://[::1]:8080")!))
        XCTAssertFalse(HubPin.pairingURLAllowed(URL(string: "http://192.0.2.10:8080")!))
        XCTAssertFalse(HubPin.pairingURLAllowed(URL(string: "http://hub.example.com")!))
        XCTAssertFalse(HubPin.pairingURLAllowed(URL(string: "http://127.0.0.1.example.com")!), "not loopback")
        XCTAssertFalse(HubPin.pairingURLAllowed(URL(string: "ftp://127.0.0.1")!))
    }

    func testCodes() {
        let (secret, pin) = HubPin.splitCode("7kq4-m2xd jqmp-fet1")
        XCTAssertEqual(secret, "7KQ4M2XD")
        XCTAssertEqual(pin, "JQMPFET1")
        XCTAssertNil(HubPin.splitCode("WVPC-K1TX").pin)
        XCTAssertEqual(HubPin.normalizeCode("o-i-l-u"), "011V")
        XCTAssertEqual(HubPin.grouped("95e967bb416e8f415905b78bc34cc1e8a2d6b2dc"), "95e9 67bb 416e 8f41 5905 b78b c34c c1e8")
    }
}

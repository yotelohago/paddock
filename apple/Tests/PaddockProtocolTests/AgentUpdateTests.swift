import XCTest
@testable import PaddockProtocol

final class AgentUpdateTests: XCTestCase {
    let sha = String(repeating: "0123456789abcdef", count: 4)

    func testVersionOrder() throws {
        let order = ["0.3.0", "0.4.0-alpha", "0.4.0-alpha.1", "0.4.0-alpha.beta", "0.4.0-beta", "0.4.0-beta.2",
                     "0.4.0-beta.11", "0.4.0-rc.1", "v0.4.0", "0.4.1", "0.10.0", "1.0.0"]
        let vs = try order.map { try XCTUnwrap(SemanticVersion($0), $0) }
        for i in 0..<(vs.count - 1) {
            XCTAssertLessThan(vs[i], vs[i + 1], "\(order[i]) < \(order[i + 1])")
            XCTAssertFalse(vs[i + 1] < vs[i])
        }
        XCTAssertEqual(SemanticVersion("v1.2.3"), SemanticVersion("1.2.3+build"))
        XCTAssertNil(SemanticVersion("app-0.4.0"))
        XCTAssertNil(SemanticVersion("1.2"))
        XCTAssertNil(SemanticVersion("01.2.3"))
        XCTAssertTrue(SemanticVersion("0.4.0-beta.1")!.isRelease)
        XCTAssertFalse(SemanticVersion("0.2.0-dev")!.isRelease)
        XCTAssertFalse(SemanticVersion("0.4.1-dev+abc")!.isRelease)
    }

    func testArtifactsAndArgs() throws {
        let cases: [(OSKind, AgentInstall.Kind, String, String, String)] = [
            (.macos, .macosService, "universal", "paddock_0.4.0_darwin_universal.tar.gz", "checksums.txt"),
            (.linux, .deb, "arm64", "paddock_0.4.0_arm64.deb", "checksums.txt"),
            (.linux, .rpm, "amd64", "paddock_0.4.0_amd64.rpm", "checksums.txt"),
            (.linux, .apk, "armv7", "paddock_0.4.0_armv7.apk", "checksums.txt"),
            (.linux, .tarball, "amd64", "paddock_0.4.0_linux_amd64.tar.gz", "checksums.txt"),
            (.windows, .msi, "arm64", "paddock_0.4.0_windows_arm64.msi", "checksums-msi.txt"),
        ]
        for (os, kind, arch, name, sums) in cases {
            let a = try XCTUnwrap(AgentArtifact(version: "v0.4.0", os: os, install: AgentInstall(kind: kind, artifactArch: arch, updatable: true)))
            XCTAssertEqual(a.name, name); XCTAssertEqual(a.checksumsFile, sums)
            let args = UpdateAgentArgs(version: "v0.4.0", artifact: a.name, sha256: sha.uppercased())
            XCTAssertTrue(args.isValid, name)
            XCTAssertEqual(args.url, "https://github.com/yotelohago/paddock/releases/download/v0.4.0/" + name)
        }
        for kind in [AgentInstall.Kind.packageRepo, .container, .readonly, .dev, .unknown] {
            XCTAssertNil(AgentArtifact(version: "v0.4.0", os: .linux, install: AgentInstall(kind: kind, artifactArch: "amd64", updatable: false)))
        }
        var bad = UpdateAgentArgs(version: "v0.4.0", artifact: "paddock_0.4.0_arm64.deb", sha256: sha)
        bad.url = "https://example.com/paddock_0.4.0_arm64.deb"
        XCTAssertFalse(bad.isValid)
        XCTAssertFalse(UpdateAgentArgs(version: "0.4.0", artifact: "paddock_0.4.0_arm64.deb", sha256: sha).isValid)
        XCTAssertFalse(UpdateAgentArgs(version: "v0.4.0", artifact: "paddock_0.3.0_arm64.deb", sha256: sha).isValid)
        XCTAssertFalse(UpdateAgentArgs(version: "v0.4.0", artifact: "paddock_0.4.0_arm64.deb", sha256: "abc").isValid)
    }

    func testUnknownInstallKindDecodes() throws {
        let json = #"{"kind":"snap","capabilities":[],"updatable":false}"#
        let i = try PaddockJSON.makeDecoder().decode(AgentInstall.self, from: Data(json.utf8))
        XCTAssertEqual(i.kind, .unknown)
    }
}

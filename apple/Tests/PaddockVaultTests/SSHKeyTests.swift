import Foundation
import PaddockVault
import XCTest

final class SSHKeyTests: XCTestCase {
    /// The real ssh-keygen reads our private key and agrees on the public key and fingerprint.
    func testOpenSSHAcceptsGeneratedKeys() throws {
        let k = SSHKeyPair.generateEd25519(comment: "paddock@test")
        XCTAssertTrue(k.publicKeyLine.hasPrefix("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"))
        let dir = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appending(path: "id")
        try Data(k.privateKeyPEM.utf8).write(to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)

        func run(_ args: [String]) throws -> String {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
            p.arguments = args
            let out = Pipe()
            p.standardOutput = out
            p.standardError = Pipe()
            try p.run()
            p.waitUntilExit()
            XCTAssertEqual(p.terminationStatus, 0, args.joined(separator: " "))
            return String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let derived = try run(["-y", "-f", file.path])
        XCTAssertEqual(derived.split(separator: " ").prefix(2).joined(separator: " "),
                       k.publicKeyLine.split(separator: " ").prefix(2).joined(separator: " "))
        let fp = try run(["-l", "-E", "sha256", "-f", file.path])
        XCTAssertTrue(fp.contains(k.fingerprint), "\(fp) vs \(k.fingerprint)")
        XCTAssertEqual(SSHKeyPair.describe(publicKeyLine: k.publicKeyLine)?.fingerprint, k.fingerprint)
    }
}

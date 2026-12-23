import Foundation

// Agent self-update (updateAgent command; updateAgentArgs.schema.json and
// agentInstall.schema.json). The admin signs the exact release artifact: its
// URL and SHA-256. The agent downloads only from the project's GitHub
// releases, checks the hash first, refuses the same or an older version, and
// installs with the platform's own method.

/// Args of a signed `updateAgent` command.
public struct UpdateAgentArgs: Codable, Sendable, Hashable {
    /// The only place agents download updates from.
    public static let releaseDownloadPrefix = "https://github.com/yotelohago/paddock/releases/download/"

    /// Release tag: v0.4.0, v0.4.0-beta.2.
    public var version: String
    /// `releaseDownloadPrefix + version + "/" + artifact`.
    public var url: String
    /// Lowercase hex SHA-256 of the artifact (from checksums.txt or checksums-msi.txt).
    public var sha256: String
    /// Release file name, e.g. paddock_0.4.0_arm64.deb.
    public var artifact: String

    public init(version: String, url: String, sha256: String, artifact: String) {
        self.version = version; self.url = url; self.sha256 = sha256; self.artifact = artifact
    }

    /// Builds the args for a release artifact; the URL is derived, never typed.
    public init(version: String, artifact: String, sha256: String) {
        self.init(version: version, url: Self.releaseDownloadPrefix + version + "/" + artifact,
                  sha256: sha256.lowercased(), artifact: artifact)
    }

    /// The batch args (`BatchPayload.args`).
    public var jsonArgs: [String: JSONValue] {
        ["version": .string(version), "url": .string(url), "sha256": .string(sha256), "artifact": .string(artifact)]
    }

    /// Whether the agent will accept these args (it checks again).
    public var isValid: Bool {
        guard version.hasPrefix("v"), let v = SemanticVersion(version), v.build == nil else { return false }
        let bare = String(version.dropFirst())
        let hex = Set("0123456789abcdef")
        guard sha256.count == 64, sha256.allSatisfy({ hex.contains($0) }) else { return false }
        guard artifact.hasPrefix("paddock_\(bare)_"),
              [".tar.gz", ".deb", ".rpm", ".apk", ".msi"].contains(where: { artifact.hasSuffix($0) }),
              artifact.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "._-".contains($0)) })
        else { return false }
        return url == Self.releaseDownloadPrefix + version + "/" + artifact
    }
}

/// How the agent is installed and whether it can update itself.
public struct AgentInstall: Codable, Sendable, Hashable {
    public enum Kind: String, LenientStringEnum {
        /// LaunchDaemon installed from the darwin tarball (install.sh, the app).
        case macosService
        /// A package file from a release (dpkg / rpm / apk).
        case deb, rpm, apk
        /// The binary from the linux tarball.
        case tarball
        /// The Windows installer.
        case msi
        /// apt/dnf/zypper repository: updated by the package manager.
        case packageRepo
        /// Inside a container (agents before 0.6.1): update the image.
        case container
        /// Read-only build (no command runner).
        case readonly
        /// Development or app debug build.
        case dev
        case unknown
        public static var unknownCase: Self { .unknown }
    }

    public var kind: Kind
    /// Architecture in release artifact names: universal (macOS), amd64, arm64, armv7.
    public var artifactArch: String?
    /// For packageRepo: the package manager that updates the agent (apt, dnf, yum, zypper, apk).
    public var packageManager: String?
    /// Optional command kinds this agent build understands (e.g. "updateAgent").
    public var capabilities: [String]
    /// The agent accepts updateAgent; otherwise `reason` says why not.
    public var updatable: Bool
    public var reason: String?
    /// Runs inside a container (agents from 0.6.1; older ones report kind container). Updating
    /// works as for `kind`, but recreating the container from its image brings back the image's version.
    public var container: Bool?

    public init(kind: Kind, artifactArch: String? = nil, packageManager: String? = nil, capabilities: [String] = [], updatable: Bool, reason: String? = nil,
                container: Bool? = nil) {
        self.kind = kind; self.artifactArch = artifactArch; self.packageManager = packageManager; self.capabilities = capabilities; self.updatable = updatable; self.reason = reason
        self.container = container
    }

    /// In a container, by either report (kind container from older agents, or the flag).
    public var inContainer: Bool { container == true || kind == .container }

    public var supportsUpdateAgent: Bool { capabilities.contains(CommandKind.updateAgent.rawValue) }
}

/// The release file an agent updates from, and the checksum file listing it.
public struct AgentArtifact: Sendable, Hashable {
    public var name: String
    /// checksums.txt or checksums-msi.txt (sha256sum format).
    public var checksumsFile: String

    /// nil when this agent can't update from a release file.
    public init?(version: String, os: OSKind?, install: AgentInstall) {
        let v = version.hasPrefix("v") ? String(version.dropFirst()) : version
        let arch = install.artifactArch ?? ""
        let linuxArch = ["amd64", "arm64", "armv7"].contains(arch)
        switch (install.kind, os) {
        case (.macosService, .macos?):
            name = "paddock_\(v)_darwin_universal.tar.gz"; checksumsFile = "checksums.txt"
        case (.deb, .linux?) where linuxArch, (.rpm, .linux?) where linuxArch, (.apk, .linux?) where linuxArch:
            name = "paddock_\(v)_\(arch).\(install.kind.rawValue)"; checksumsFile = "checksums.txt"
        case (.tarball, .linux?) where linuxArch:
            name = "paddock_\(v)_linux_\(arch).tar.gz"; checksumsFile = "checksums.txt"
        case (.msi, .windows?) where arch == "amd64" || arch == "arm64":
            name = "paddock_\(v)_windows_\(arch).msi"; checksumsFile = "checksums-msi.txt"
        default:
            return nil
        }
    }
}

/// A semantic version ("1.2.3", "v1.2.3-beta.1"), ordered by semver precedence
/// (build metadata is ignored).
public struct SemanticVersion: Sendable, Hashable, Comparable, CustomStringConvertible {
    public var major: Int, minor: Int, patch: Int
    public var prerelease: [String]
    public var build: String?

    public init?(_ string: String) {
        var s = Substring(string)
        if s.hasPrefix("v") { s = s.dropFirst() }
        var build: String?
        if let plus = s.firstIndex(of: "+") {
            build = String(s[s.index(after: plus)...]); s = s[..<plus]
            guard Self.validIdentifiers(build!) else { return nil }
        }
        var pre: [String] = []
        if let dash = s.firstIndex(of: "-") {
            let p = String(s[s.index(after: dash)...]); s = s[..<dash]
            guard Self.validIdentifiers(p) else { return nil }
            pre = p.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        }
        let parts = s.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else { return nil }
        var nums: [Int] = []
        for p in parts {
            guard !p.isEmpty, p.allSatisfy(\.isASCII), p.allSatisfy(\.isNumber), p == "0" || !p.hasPrefix("0"), let n = Int(p) else { return nil }
            nums.append(n)
        }
        major = nums[0]; minor = nums[1]; patch = nums[2]; prerelease = pre; self.build = build
    }

    private static func validIdentifiers(_ s: String) -> Bool {
        let ids = s.split(separator: ".", omittingEmptySubsequences: false)
        return !ids.isEmpty && ids.allSatisfy { !$0.isEmpty && $0.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") } }
    }

    /// A release build's version, not a development one ("-dev", snapshots, "app-…").
    public var isRelease: Bool { build == nil && !prerelease.contains { ["dev", "snapshot"].contains($0.lowercased()) } }

    public var description: String {
        "\(major).\(minor).\(patch)" + (prerelease.isEmpty ? "" : "-" + prerelease.joined(separator: ".")) + (build.map { "+" + $0 } ?? "")
    }

    public static func == (a: Self, b: Self) -> Bool {
        a.major == b.major && a.minor == b.minor && a.patch == b.patch && a.prerelease == b.prerelease
    }

    public func hash(into h: inout Hasher) { h.combine(major); h.combine(minor); h.combine(patch); h.combine(prerelease) }

    public static func < (a: Self, b: Self) -> Bool {
        if a.major != b.major { return a.major < b.major }
        if a.minor != b.minor { return a.minor < b.minor }
        if a.patch != b.patch { return a.patch < b.patch }
        switch (a.prerelease.isEmpty, b.prerelease.isEmpty) {
        case (true, true), (true, false): return false // a release is newer than its pre-releases
        case (false, true): return true
        case (false, false): break
        }
        for (x, y) in zip(a.prerelease, b.prerelease) where x != y {
            switch (Int(x), Int(y)) {
            case let (i?, j?): return i < j
            case (_?, nil): return true // numeric identifiers sort first
            case (nil, _?): return false
            case (nil, nil): return x < y
            }
        }
        return a.prerelease.count < b.prerelease.count
    }
}

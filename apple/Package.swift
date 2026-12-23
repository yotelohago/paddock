// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Paddock",
    platforms: [.macOS(.v14), .iOS(.v17)],
    products: [
        .library(name: "PaddockProtocol", targets: ["PaddockProtocol"]),
        .library(name: "PaddockSigning", targets: ["PaddockSigning"]),
        .library(name: "PaddockVault", targets: ["PaddockVault"]),
    ],
    targets: [
        // Codable wire models shared by the admin app (and tools). Mirrors protocol/schema.
        .target(name: "PaddockProtocol"),
        // Admin signing key in the Secure Enclave (Touch ID) + batch/cancel signing.
        .target(name: "PaddockSigning", dependencies: ["PaddockProtocol"]),
        // The vault (SPEC §17): items encrypted on the admin Mac; the hub stores ciphertext only.
        .target(name: "PaddockVault", dependencies: ["PaddockProtocol"]),
        .testTarget(name: "PaddockProtocolTests", dependencies: ["PaddockProtocol"]),
        .testTarget(name: "PaddockVaultTests", dependencies: ["PaddockVault", "PaddockProtocol"]),
        .testTarget(name: "PaddockSigningTests", dependencies: ["PaddockSigning", "PaddockProtocol"]),
    ]
)

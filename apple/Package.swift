// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Paddock",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "PaddockProtocol", targets: ["PaddockProtocol"]),
        .library(name: "PaddockSigning", targets: ["PaddockSigning"]),
    ],
    targets: [
        // Codable wire models shared by the admin app (and tools). Mirrors protocol/schema.
        .target(name: "PaddockProtocol"),
        // Admin signing key in the Secure Enclave (Touch ID) + batch/cancel signing.
        .target(name: "PaddockSigning", dependencies: ["PaddockProtocol"]),
        .testTarget(name: "PaddockProtocolTests", dependencies: ["PaddockProtocol"]),
        .testTarget(name: "PaddockSigningTests", dependencies: ["PaddockSigning", "PaddockProtocol"]),
    ]
)

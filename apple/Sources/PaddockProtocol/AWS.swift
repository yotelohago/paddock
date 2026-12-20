import Foundation

// AWS read-only discovery on the hub (SPEC §18).

public struct AWSSettings: Codable, Sendable, Hashable {
    public var enabled: Bool
    public var regions: [String]
    public var roleArn: String?
    public var externalId: String?
    public init(enabled: Bool, regions: [String], roleArn: String? = nil, externalId: String? = nil) {
        self.enabled = enabled; self.regions = regions; self.roleArn = roleArn; self.externalId = externalId
    }
}

public struct AWSInstance: Codable, Sendable, Hashable, Identifiable {
    public var instanceId: String
    public var region: String
    public var name: String?
    public var state: String
    public var type: String?
    public var arch: String?
    public var platform: String?
    public var privateIp: String?
    public var publicIp: String?
    public var imageId: String?
    public var keyName: String?
    public var launchTime: Date?
    /// Session Manager ping status (Online, ConnectionLost, Inactive); nil: not managed by SSM.
    public var ssmStatus: String?
    public var ssmAgentVersion: String?
    /// The OS Session Manager reports ("Ubuntu 24.04", "Amazon Linux 2023").
    public var osName: String?
    /// The enrolled machine running on this instance.
    public var machineId: String?
    public var id: String { instanceId }
}

public struct AWSStatus: Codable, Sendable, Hashable {
    public var settings: AWSSettings
    /// False when the hub runs offline (PADDOCK_OFFLINE).
    public var available: Bool
    public var credentialSource: String?
    public var account: String?
    public var arn: String?
    public var lastRefresh: Date?
    public var error: String?
    public var regionErrors: [String: String]?
    public var instances: [AWSInstance]
    /// Credentials an admin gave the hub (never the secret).
    public var hubCredentials: AWSHubCredentials?
}

/// Credentials an admin gave the hub: an access key (stored on the hub) or a
/// signed-in session pushed from an admin Mac (memory only, renewed by it).
public struct AWSHubCredentials: Codable, Sendable, Hashable {
    public static let accessKey = "accessKey", session = "session"
    public var kind: String
    public var label: String
    public var keyHint: String
    public var expiresAt: Date?
    public var setBy: String
    public var setAt: Date
}

/// PUT /api/v1/aws/credentials.
public struct AWSCredentialsRequest: Codable, Sendable, Hashable {
    public var kind: String
    public var label: String
    public var accessKeyId: String
    public var secretAccessKey: String
    public var sessionToken: String?
    public var expiration: Date?
    public init(kind: String, label: String, accessKeyId: String, secretAccessKey: String, sessionToken: String? = nil, expiration: Date? = nil) {
        self.kind = kind; self.label = label; self.accessKeyId = accessKeyId; self.secretAccessKey = secretAccessKey
        self.sessionToken = sessionToken; self.expiration = expiration
    }
}

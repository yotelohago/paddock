import Foundation

// Containers (Docker and Podman; docs/containers.md). Engines and counts come
// with the inventory; the rest is asked of the agent live and never stored.

/// A Docker or Podman engine on a machine.
public struct ContainerEngine: Codable, Sendable, Hashable, Identifiable {
    /// docker, podman, or <kind>@<user> for a user's own engine.
    public var id: String
    public var kind: ContainerEngineKind
    public var version: String?
    public var apiVersion: String?
    public var rootless: Bool?
    public var user: String?
    public var running: Int
    /// Created, exited and dead.
    public var stopped: Int
    public var paused: Int?
    public var images: Int?
    /// A compose tool is installed (compose actions work).
    public var compose: Bool?
    /// Found but didn't answer.
    public var error: String?
    public init(id: String, kind: ContainerEngineKind, version: String? = nil, apiVersion: String? = nil, rootless: Bool? = nil,
                user: String? = nil, running: Int = 0, stopped: Int = 0, paused: Int? = nil, images: Int? = nil,
                compose: Bool? = nil, error: String? = nil) {
        self.id = id; self.kind = kind; self.version = version; self.apiVersion = apiVersion; self.rootless = rootless
        self.user = user; self.running = running; self.stopped = stopped; self.paused = paused; self.images = images
        self.compose = compose; self.error = error
    }
}

public enum ContainerEngineKind: String, LenientStringEnum {
    case docker, podman, other
    public static var unknownCase: Self { .other }
}

/// Hub -> agent.
public struct ContainerRequest: Codable, Sendable, Hashable {
    public var requestId: String
    /// overview | logs
    public var op: String
    public var engine: String?
    public var container: String?
    public var tail: Int?
    public var since: Date?
    public var stats: Bool?
    public init(requestId: String, op: String, engine: String? = nil, container: String? = nil, tail: Int? = nil,
                since: Date? = nil, stats: Bool? = nil) {
        self.requestId = requestId; self.op = op; self.engine = engine; self.container = container; self.tail = tail
        self.since = since; self.stats = stats
    }
}

/// Agent -> hub, and `GET /api/v1/machines/{id}/containers[/{container}/logs]`.
public struct ContainerResponse: Codable, Sendable, Hashable {
    public var requestId: String
    public var machineId: String?
    public var sampledAt: Date
    public var error: String?
    public var engines: [ContainerEngine]
    public var containers: [Container]?
    public var images: [ContainerImage]?
    public var volumes: [ContainerVolume]?
    public var composeProjects: [ComposeProject]?
    public var logs: ContainerLogs?
    public var truncated: Bool?
    public init(requestId: String = "", machineId: String? = nil, sampledAt: Date, error: String? = nil, engines: [ContainerEngine],
                containers: [Container]? = nil, images: [ContainerImage]? = nil, volumes: [ContainerVolume]? = nil,
                composeProjects: [ComposeProject]? = nil, logs: ContainerLogs? = nil, truncated: Bool? = nil) {
        self.requestId = requestId; self.machineId = machineId; self.sampledAt = sampledAt; self.error = error; self.engines = engines
        self.containers = containers; self.images = images; self.volumes = volumes; self.composeProjects = composeProjects
        self.logs = logs; self.truncated = truncated
    }
}

public enum ContainerState: String, LenientStringEnum {
    case running, paused, restarting, created, exited, removing, dead, other
    public static var unknownCase: Self { .other }
}

public struct Container: Codable, Sendable, Hashable, Identifiable {
    public var engine: String
    public var id: String
    public var name: String
    public var image: String
    public var imageId: String?
    public var command: String?
    public var state: ContainerState
    /// The engine's text ("Up 2 hours").
    public var status: String?
    public var createdAt: Date
    public var startedAt: Date?
    public var finishedAt: Date?
    public var exitCode: Int?
    public var restartPolicy: String?
    public var ports: [ContainerPort]?
    /// Named volumes it uses.
    public var volumes: [String]?
    public var composeProject: String?
    public var composeService: String?
    public var stats: ContainerStats?
    public init(engine: String, id: String, name: String, image: String, imageId: String? = nil, command: String? = nil,
                state: ContainerState, status: String? = nil, createdAt: Date, startedAt: Date? = nil, finishedAt: Date? = nil,
                exitCode: Int? = nil, restartPolicy: String? = nil, ports: [ContainerPort]? = nil, volumes: [String]? = nil,
                composeProject: String? = nil, composeService: String? = nil, stats: ContainerStats? = nil) {
        self.engine = engine; self.id = id; self.name = name; self.image = image; self.imageId = imageId; self.command = command
        self.state = state; self.status = status; self.createdAt = createdAt; self.startedAt = startedAt; self.finishedAt = finishedAt
        self.exitCode = exitCode; self.restartPolicy = restartPolicy; self.ports = ports; self.volumes = volumes
        self.composeProject = composeProject; self.composeService = composeService; self.stats = stats
    }
}

public struct ContainerPort: Codable, Sendable, Hashable {
    public var ip: String?
    public var privatePort: Int
    public var publicPort: Int?
    public var `protocol`: String
    public init(ip: String? = nil, privatePort: Int, publicPort: Int? = nil, protocol: String = "tcp") {
        self.ip = ip; self.privatePort = privatePort; self.publicPort = publicPort; self.protocol = `protocol`
    }
}

public struct ContainerStats: Codable, Sendable, Hashable {
    /// Of one core: 100 = one core busy.
    public var cpuPercent: Double
    public var memBytes: UInt64
    public var memLimitBytes: UInt64?
    public var netRxBytes: UInt64
    public var netTxBytes: UInt64
    public var pids: Int?
    public init(cpuPercent: Double, memBytes: UInt64, memLimitBytes: UInt64? = nil, netRxBytes: UInt64 = 0, netTxBytes: UInt64 = 0, pids: Int? = nil) {
        self.cpuPercent = cpuPercent; self.memBytes = memBytes; self.memLimitBytes = memLimitBytes
        self.netRxBytes = netRxBytes; self.netTxBytes = netTxBytes; self.pids = pids
    }
}

public struct ContainerImage: Codable, Sendable, Hashable, Identifiable {
    public var engine: String
    public var id: String
    /// repo:tag
    public var tags: [String]?
    public var sizeBytes: Int64
    public var createdAt: Date
    /// Containers using it (any state).
    public var containers: Int
    public var dangling: Bool?
    public init(engine: String, id: String, tags: [String]? = nil, sizeBytes: Int64, createdAt: Date, containers: Int = 0, dangling: Bool? = nil) {
        self.engine = engine; self.id = id; self.tags = tags; self.sizeBytes = sizeBytes; self.createdAt = createdAt
        self.containers = containers; self.dangling = dangling
    }
}

public struct ContainerVolume: Codable, Sendable, Hashable, Identifiable {
    public var engine: String
    public var name: String
    public var driver: String?
    public var mountpoint: String?
    public var createdAt: Date?
    public var composeProject: String?
    public var containers: Int
    public var id: String { engine + "/" + name }
    public init(engine: String, name: String, driver: String? = nil, mountpoint: String? = nil, createdAt: Date? = nil,
                composeProject: String? = nil, containers: Int = 0) {
        self.engine = engine; self.name = name; self.driver = driver; self.mountpoint = mountpoint; self.createdAt = createdAt
        self.composeProject = composeProject; self.containers = containers
    }
}

public enum ComposeStatus: String, LenientStringEnum {
    case running, partial, stopped, other
    public static var unknownCase: Self { .other }
}

public struct ComposeProject: Codable, Sendable, Hashable, Identifiable {
    public var engine: String
    public var name: String
    public var workingDir: String?
    public var configFiles: [String]?
    public var services: [String]
    public var running: Int
    public var total: Int
    public var status: ComposeStatus
    public var id: String { engine + "/" + name }
    public init(engine: String, name: String, workingDir: String? = nil, configFiles: [String]? = nil, services: [String],
                running: Int, total: Int, status: ComposeStatus) {
        self.engine = engine; self.name = name; self.workingDir = workingDir; self.configFiles = configFiles
        self.services = services; self.running = running; self.total = total; self.status = status
    }
}

public struct ContainerLogs: Codable, Sendable, Hashable {
    public var container: String
    public var lines: [ContainerLogLine]
    public var truncated: Bool?
    public init(container: String, lines: [ContainerLogLine], truncated: Bool? = nil) {
        self.container = container; self.lines = lines; self.truncated = truncated
    }
}

public struct ContainerLogLine: Codable, Sendable, Hashable {
    public var at: Date?
    /// stdout | stderr
    public var stream: String
    public var text: String
    public init(at: Date? = nil, stream: String, text: String) { self.at = at; self.stream = stream; self.text = text }
}

// MARK: - the signed command

/// Args of a `container` command (containerArgs.schema.json).
public struct ContainerArgs: Codable, Sendable, Hashable {
    public var engine: String
    /// start stop restart kill remove imageRemove imagePull composeUp composeDown composeRestart composePull run
    public var action: String
    public var container: String?
    public var image: String?
    public var project: String?
    public var force: Bool?
    public var run: ContainerRunSpec?
    public init(engine: String, action: String, container: String? = nil, image: String? = nil, project: String? = nil,
                force: Bool? = nil, run: ContainerRunSpec? = nil) {
        self.engine = engine; self.action = action; self.container = container; self.image = image; self.project = project
        self.force = force; self.run = run
    }
}

/// A saved `docker run`: every part is its own argument, never a shell string.
public struct ContainerRunSpec: Codable, Sendable, Hashable {
    public var image: String
    public var name: String?
    /// [ip:]host:container[/proto]
    public var ports: [String]?
    /// KEY=value
    public var env: [String]?
    /// source:target[:options]
    public var volumes: [String]?
    /// no | always | unless-stopped | on-failure[:N]
    public var restart: String?
    /// Extra `run` options, one argument each.
    public var args: [String]?
    /// After the image.
    public var command: [String]?
    public init(image: String, name: String? = nil, ports: [String]? = nil, env: [String]? = nil, volumes: [String]? = nil,
                restart: String? = nil, args: [String]? = nil, command: [String]? = nil) {
        self.image = image; self.name = name; self.ports = ports; self.env = env; self.volumes = volumes
        self.restart = restart; self.args = args; self.command = command
    }
}

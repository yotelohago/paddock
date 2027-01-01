// Package protocol holds the Go mirror of protocol/schema. The schemas are
// authoritative; protocol_test.go decodes every fixture into these types.
package protocol

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"time"
)

const Version = 1

// Message types (envelope "type").
const (
	// agent -> hub
	TypeHello           = "hello"
	TypeHeartbeat       = "heartbeat"
	TypeInventory       = "inventory"
	TypePower           = "power"
	TypeCommandAccepted = "commandAccepted"
	TypeCommandRejected = "commandRejected"
	TypeCommandOutput   = "commandOutput"
	TypeCommandResult   = "commandResult"
	TypeBackfill        = "backfill"
	// hub -> agent
	TypeWelcome          = "welcome"
	TypeAck              = "ack"
	TypeCommand          = "command"
	TypeCancel           = "cancel"
	TypeRequestInventory = "requestInventory"
	TypeSecrets          = "secrets"
	// hub -> admin events
	TypeMachineStatus    = "machine.status"
	TypeMachineHeartbeat = "machine.heartbeat"
	TypeMachineInventory = "machine.inventory"
	TypeMachineRemoved   = "machine.removed"
	TypeCommandOutputEv  = "command.output"
	TypeCommandResultEv  = "command.result"
)

type Envelope struct {
	V       int             `json:"v"`
	Type    string          `json:"type"`
	ID      string          `json:"id"`
	TS      time.Time       `json:"ts"`
	Payload json.RawMessage `json:"payload"`
}

// NewEnvelope builds an envelope with a fresh ULID.
func NewEnvelope(typ string, ts time.Time, payload any) (Envelope, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{V: Version, Type: typ, ID: NewULID(ts), TS: ts.UTC(), Payload: raw}, nil
}

// ---- agent -> hub ----

const (
	OSMacOS   = "macos"
	OSLinux   = "linux"
	OSWindows = "windows"
)

type Hello struct {
	AgentVersion string    `json:"agentVersion"`
	Hostname     string    `json:"hostname"`
	OS           string    `json:"os"`
	OSVersion    string    `json:"osVersion"`
	OSBuild      string    `json:"osBuild"`
	BootTime     time.Time `json:"bootTime"`
	LastSeq      int64     `json:"lastSeq"`
	Epoch        string    `json:"epoch"`
}

type Heartbeat struct {
	Seq         int64     `json:"seq"`
	SampledAt   time.Time `json:"sampledAt"`
	UptimeSec   int64     `json:"uptimeSec"`
	IdleSeconds int64     `json:"idleSeconds"`
	ConsoleUser *string   `json:"consoleUser"`
	Load1       float64   `json:"load1"`
	// Load5, Load15: nil where the OS has no load average (Windows) and from older agents.
	Load5          *float64 `json:"load5,omitempty"`
	Load15         *float64 `json:"load15,omitempty"`
	MemoryPressure string   `json:"memoryPressure"`
	DiskFreeBytes  int64    `json:"diskFreeBytes"`
	// Services the hub asked to watch (TypeWatch); omitted when none.
	Services []ServiceState `json:"services,omitempty"`
	Files    []FileState    `json:"files,omitempty"`
	Ports    []PortState    `json:"ports,omitempty"`
	// Net: cumulative interface counters (SPEC §22); omitted by older agents.
	Net *NetCounters `json:"net,omitempty"`
	// CPU, Memory and Disks (SPEC §29); omitted by older agents. CPU is the
	// share since the previous heartbeat, so the first one after start has none.
	CPU    *CPUUsage    `json:"cpu,omitempty"`
	Memory *MemoryUsage `json:"memory,omitempty"`
	Disks  []DiskUsage  `json:"disks,omitempty"`
	// DiskIO: local disk I/O rates since the previous heartbeat (nil on the
	// first one, where the OS doesn't report it, and from older agents).
	DiskIO *DiskIO `json:"diskIO,omitempty"`
	// Thermal: temperatures and fans (nil where none are readable and from older agents).
	Thermal *Thermal `json:"thermal,omitempty"`
	// NoSleep: the machine's No Sleep session (nil from older agents).
	NoSleep *NoSleepStatus `json:"noSleep,omitempty"`
}

// DiskIO: bytes and operations per second over whole physical disks.
type DiskIO struct {
	ReadBytesPerSec  float64  `json:"readBytesPerSec"`
	WriteBytesPerSec float64  `json:"writeBytesPerSec"`
	ReadOpsPerSec    *float64 `json:"readOpsPerSec,omitempty"`
	WriteOpsPerSec   *float64 `json:"writeOpsPerSec,omitempty"`
}

// CPUUsage: percent of all CPU time (every core). Fields the OS doesn't
// report are nil.
type CPUUsage struct {
	UsedPercent float64  `json:"usedPercent"`
	User        *float64 `json:"user,omitempty"`
	System      *float64 `json:"system,omitempty"`
	Nice        *float64 `json:"nice,omitempty"`
	IOWait      *float64 `json:"iowait,omitempty"`
	IRQ         *float64 `json:"irq,omitempty"`
	Steal       *float64 `json:"steal,omitempty"`
	Idle        *float64 `json:"idle,omitempty"`
}

type MemoryUsage struct {
	TotalBytes     uint64  `json:"totalBytes"`
	UsedBytes      uint64  `json:"usedBytes"`
	CachedBytes    *uint64 `json:"cachedBytes,omitempty"`
	FreeBytes      *uint64 `json:"freeBytes,omitempty"`
	SwapTotalBytes *uint64 `json:"swapTotalBytes,omitempty"`
	SwapUsedBytes  *uint64 `json:"swapUsedBytes,omitempty"`
}

// MaxDisks caps the disks in a heartbeat.
const MaxDisks = 32

type DiskUsage struct {
	Mount      string `json:"mount"`
	FSType     string `json:"fsType,omitempty"`
	TotalBytes int64  `json:"totalBytes"`
	FreeBytes  int64  `json:"freeBytes"`
}

const (
	PowerWillSleep    = "willSleep"
	PowerDidWake      = "didWake"
	PowerWillPowerOff = "willPowerOff"
	PowerWillRestart  = "willRestart"
)

type Power struct {
	Seq       int64     `json:"seq"`
	SampledAt time.Time `json:"sampledAt"`
	Event     string    `json:"event"`
}

// Record is one buffered sample (heartbeat or power) inside a backfill.
type Record struct {
	Type    string          `json:"type"` // heartbeat | power
	Payload json.RawMessage `json:"payload"`
}

type Backfill struct {
	Records []Record `json:"records"`
	Dropped int64    `json:"dropped"`
}

type Welcome struct {
	AckSeq     int64      `json:"ackSeq"`
	ServerTime time.Time  `json:"serverTime"`
	HubID      string     `json:"hubId"`
	AdminKeys  []AdminKey `json:"adminKeys"`
	// KeySet is the latest signed admin key set, if any (agents apply it only
	// when it's newer and signed by a key they already trust).
	KeySet *Signed `json:"keySet,omitempty"`
	// HubAddresses: every address on which the hub presents its own pinned
	// key (SPEC §4.3). nil from older hubs; a hub that has none sends [].
	HubAddresses []HubAddress `json:"hubAddresses,omitzero"`
}

// AdminKey is an admin Mac's P-256 public key (65-byte X9.63, base64).
type AdminKey struct {
	KeyID      string `json:"keyId"`
	PublicKey  string `json:"publicKey"`
	DeviceName string `json:"deviceName,omitempty"`
	// Role (SPEC §34.2): owner | admin | operator | viewer | vaultReader.
	// Absent means owner, so key sets from before roles mean what they meant.
	// Only a signed key set gives a role power: agents ignore the roles in
	// lists the hub sends unsigned (welcome, enroll, admin-keys) and take
	// them only from a signed set they verify (agent.PinTrust).
	Role string `json:"role,omitempty"`
	// Access (SPEC §34.4): the key's grants, when customised beyond its
	// role's preset (absent: the role's preset). Meaningful only inside a
	// signed key set, like Role; see access.go.
	Access []AccessGrant `json:"access,omitzero"`
}

type Ack struct {
	AckSeq int64 `json:"ackSeq"`
}

type Disk struct {
	Mount      string `json:"mount"`
	TotalBytes int64  `json:"totalBytes"`
	FreeBytes  int64  `json:"freeBytes"`
}

// NetworkMount is a network or shared filesystem mounted on the machine
// (NFS, SMB, AFP, WebDAV, SSHFS, a VM's host share…).
type NetworkMount struct {
	Type   string `json:"type"`   // nfs | smb | afp | webdav | sshfs | 9p | virtiofs | ceph | glusterfs | fuse | other
	Source string `json:"source"` // server:/export, //server/share, \\server\share
	Mount  string `json:"mount"`  // where it is mounted (a drive letter on Windows)
	// Sizes are omitted when the share didn't answer in time.
	TotalBytes *int64 `json:"totalBytes,omitempty"`
	FreeBytes  *int64 `json:"freeBytes,omitempty"`
	// NotResponding: asking the share for its size timed out (a hung mount).
	NotResponding bool `json:"notResponding,omitempty"`
}

type Interface struct {
	Name        string   `json:"name"`
	IPv4        []string `json:"ipv4"`
	IPv6        []string `json:"ipv6"`
	MAC         *string  `json:"mac,omitempty"`
	IsTailscale bool     `json:"isTailscale,omitempty"`
	// Primary: the default route goes out through this interface.
	Primary bool `json:"primary,omitempty"`
	// IPv4CIDRs: the IPv4 addresses with their prefix length (192.0.2.21/24),
	// for subnets and broadcast addresses (Wake-on-LAN); nil from older agents.
	IPv4CIDRs []string `json:"ipv4Cidrs,omitempty"`
}

// Virtualization describes how a system runs (SPEC §16.2).
type Virtualization struct {
	Type       string  `json:"type"` // physical | vm | container | unknown
	Technology *string `json:"technology,omitempty"`
	Cloud      *string `json:"cloud,omitempty"`
	// InstanceID: the cloud instance (EC2 "i-…", from the board asset tag;
	// no network call), to match the machine with cloud discovery.
	InstanceID *string `json:"instanceId,omitempty"`
}

type SoftwareUpdate struct {
	Label           string  `json:"label"`
	Title           string  `json:"title"`
	Version         *string `json:"version,omitempty"`
	RestartRequired bool    `json:"restartRequired,omitempty"`
	Recommended     bool    `json:"recommended,omitempty"`
}

type LimaVM struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	CPUs   int    `json:"cpus,omitempty"`
	Memory int64  `json:"memory,omitempty"`
	Disk   int64  `json:"disk,omitempty"`
	Arch   string `json:"arch,omitempty"`
}

type Homebrew struct {
	Installed     bool `json:"installed"`
	OutdatedCount int  `json:"outdatedCount"`
}

type Inventory struct {
	OS                       string           `json:"os,omitempty"`
	Hostname                 string           `json:"hostname,omitempty"`
	ComputerName             string           `json:"computerName,omitempty"`
	LocalHostName            string           `json:"localHostName,omitempty"`
	Serial                   string           `json:"serial,omitempty"`
	HardwareUUID             string           `json:"hardwareUUID,omitempty"`
	ModelIdentifier          string           `json:"modelIdentifier,omitempty"`
	Chip                     string           `json:"chip,omitempty"`
	MemoryBytes              int64            `json:"memoryBytes,omitempty"`
	CPUCores                 int              `json:"cpuCores,omitempty"`
	Arch                     string           `json:"arch,omitempty"`
	Virtualization           *Virtualization  `json:"virtualization,omitempty"`
	OSVersion                string           `json:"osVersion,omitempty"`
	OSBuild                  string           `json:"osBuild,omitempty"`
	UptimeSec                int64            `json:"uptimeSec,omitempty"`
	BootTime                 *time.Time       `json:"bootTime,omitempty"`
	Disks                    []Disk           `json:"disks,omitempty"`
	NetworkMounts            []NetworkMount   `json:"networkMounts,omitempty"`
	Interfaces               []Interface      `json:"interfaces,omitempty"`
	PublicNetwork            *PublicNetwork   `json:"publicNetwork,omitempty"` // only while the hub setting PublicIPLookup is on
	SoftwareUpdates          []SoftwareUpdate `json:"softwareUpdates,omitempty"`
	SoftwareUpdatesCheckedAt *time.Time       `json:"softwareUpdatesCheckedAt,omitempty"`
	FileVault                *bool            `json:"fileVault,omitempty"`
	SIP                      *bool            `json:"sip,omitempty"`
	ScreenSharingEnabled     *bool            `json:"screenSharingEnabled,omitempty"`
	RemoteLoginEnabled       *bool            `json:"remoteLoginEnabled,omitempty"`
	AutoLoginUser            *string          `json:"autoLoginUser,omitempty"`
	LimaVMs                  []LimaVM         `json:"limaVMs,omitempty"`
	Services                 []ServiceInfo    `json:"services,omitempty"`
	// RemoteDesktop: desktop servers on the machine (VNC, RDP) and their ports.
	RemoteDesktop []RemoteDesktop `json:"remoteDesktop,omitempty"`
	// SSHHostKeys: the SSH server's host public keys, for pinning (SSH
	// clients refuse a server whose key isn't one of these).
	SSHHostKeys []SSHHostKey `json:"sshHostKeys,omitempty"`
	// SecretKeys: the agent's public keys for machine secrets (SPEC §26);
	// absent on read-only agents, which don't accept secrets.
	SecretKeys []SecretKey `json:"secretKeys,omitempty"`
	// Secrets: the state of each machine secret on this machine (no values).
	Secrets []SecretStatus `json:"secrets,omitempty"`
	// Software: installed packages and applications (name, version, source).
	Software []Software `json:"software,omitempty"`
	// LocalUsers: login accounts (root and regular users), for choosing who
	// an SSH key is installed for.
	LocalUsers []LocalUser `json:"localUsers,omitempty"`
	// ReadOnly: the agent was built without a command runner (SPEC C1).
	ReadOnly bool `json:"readOnly,omitempty"`
	// AgentInstall: how the agent is installed and whether it can update
	// itself (updateAgent); absent from older agents.
	AgentInstall *AgentInstall `json:"agentInstall,omitempty"`
	// ContainerEngines: Docker and Podman engines with their counts.
	ContainerEngines []ContainerEngine `json:"containerEngines,omitempty"`
	Homebrew         *Homebrew         `json:"homebrew,omitempty"`
	AgentConfig      *AgentConfig      `json:"agentConfig,omitempty"`
	AgentVersion     string            `json:"agentVersion"`
	CollectedAt      time.Time         `json:"collectedAt"`
	Errors           map[string]string `json:"errors"`
}

type Software struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Source    string `json:"source"` // deb | rpm | apk | app | brew | cask | windows
	Arch      string `json:"arch,omitempty"`
	Publisher string `json:"publisher,omitempty"`
	ID        string `json:"id,omitempty"` // macOS bundle id
}

// SSHHostKey is one host key of the machine's SSH server.
type SSHHostKey struct {
	Type        string `json:"type"`        // ssh-ed25519, ecdsa-sha2-nistp256, ssh-rsa…
	Fingerprint string `json:"fingerprint"` // SHA256:<unpadded base64>, as OpenSSH prints it
}

// RemoteDesktop is a desktop server the machine offers.
type RemoteDesktop struct {
	Protocol string `json:"protocol"` // vnc | rdp
	Port     int    `json:"port"`
}

// SoftwareMatch is one result of GET /api/v1/software: a machine with it.
type SoftwareMatch struct {
	MachineID string `json:"machineId"`
	Software
}

type LocalUser struct {
	Name     string `json:"name"`
	UID      int    `json:"uid"`
	FullName string `json:"fullName,omitempty"`
	Home     string `json:"home,omitempty"`
	Shell    string `json:"shell,omitempty"`
	Admin    bool   `json:"admin,omitempty"`
}

type CommandAccepted struct {
	CommandID string    `json:"commandId"`
	StartedAt time.Time `json:"startedAt"`
}

type CommandRejected struct {
	CommandID string  `json:"commandId"`
	Reason    string  `json:"reason"`
	Detail    *string `json:"detail,omitempty"`
}

// Rejection reasons (commandRejected.schema.json).
const (
	RejectBadSignature    = "badSignature"
	RejectUnknownKey      = "unknownKey"
	RejectNotTargeted     = "notTargeted"
	RejectWrongHub        = "wrongHub"
	RejectExpired         = "expired"
	RejectNotYetValid     = "notYetValid"
	RejectReplay          = "replay"
	RejectMalformed       = "malformed"
	RejectUnsupportedKind = "unsupportedKind"
	RejectReadOnly        = "readOnly" // a read-only agent (no command runner)
	RejectRole            = "role"     // the signer's role doesn't allow this command's class (SPEC §34.2)
	RejectAccess          = "access"   // the signer's access doesn't allow this kind on this machine (SPEC §34.4)
)

type CommandOutput struct {
	CommandID string `json:"commandId"`
	Stream    string `json:"stream"`
	Seq       int64  `json:"seq"`
	Chunk     string `json:"chunk"`
}

type CommandResult struct {
	CommandID       string  `json:"commandId"`
	ExitCode        *int64  `json:"exitCode"` // int64: Windows codes are unsigned 32-bit (3221225477), beyond a 32-bit hub's int
	DurationMs      int64   `json:"durationMs"`
	Status          string  `json:"status"`
	Error           *string `json:"error,omitempty"`
	StdoutTruncated bool    `json:"stdoutTruncated,omitempty"`
	StderrTruncated bool    `json:"stderrTruncated,omitempty"`
}

// ---- hub -> agent ----

// Signed wraps a batch or cancel payload signed by an admin key (signed.schema.json).
type Signed struct {
	Payload   string `json:"payload"` // base64 of the exact signed bytes
	KeyID     string `json:"keyId"`
	Signature string `json:"signature"` // base64 DER ECDSA P-256/SHA-256
}

const (
	BatchPayloadType  = "paddock.batch.v1"
	CancelPayloadType = "paddock.cancel.v1"
)

type Target struct {
	MachineID string `json:"machineId"`
	CommandID string `json:"commandId"`
}

type BatchPayload struct {
	T          string          `json:"t"`
	BatchID    string          `json:"batchId"`
	HubID      string          `json:"hubId"`
	Targets    []Target        `json:"targets"`
	Kind       string          `json:"kind"`
	Args       json.RawMessage `json:"args"`
	RunAs      string          `json:"runAs"`
	TimeoutSec int             `json:"timeoutSec"`
	IssuedAt   time.Time       `json:"issuedAt"`
	ExpiresAt  time.Time       `json:"expiresAt"`
}

type CancelPayload struct {
	T         string    `json:"t"`
	HubID     string    `json:"hubId"`
	CommandID string    `json:"commandId"`
	IssuedAt  time.Time `json:"issuedAt"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// BackupPayloadType: a signed request to export a hub backup.
const BackupPayloadType = "paddock.backup.v1"

// BackupPayload is what an owner's device signs to export a hub backup
// (POST /api/v1/hub/backup): the backup holds the hub's TLS key and every
// third-party secret, so a stolen admin token alone can't take it. The
// request id is single use, the window short (at most 10 minutes), and
// PassphraseSHA256 binds the passphrase the backup is encrypted with.
type BackupPayload struct {
	T         string    `json:"t"`
	HubID     string    `json:"hubId"`
	RequestID string    `json:"requestId"`
	IssuedAt  time.Time `json:"issuedAt"`
	ExpiresAt time.Time `json:"expiresAt"`
	// PassphraseSHA256: base64 of SHA-256 over BackupPassphraseDigest's bytes.
	PassphraseSHA256 string `json:"passphraseSHA256"`
}

// BackupPassphraseDigest is the base64 SHA-256 of
// "paddock.backup.v1\n" + hubID + "\n" + passphrase (UTF-8).
func BackupPassphraseDigest(hubID, passphrase string) string {
	sum := sha256.Sum256([]byte(BackupPayloadType + "\n" + hubID + "\n" + passphrase))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// BackupRequest is the body of POST /api/v1/hub/backup.
type BackupRequest struct {
	Passphrase string `json:"passphrase"`
	// Request: a BackupPayload signed by the calling owner's admin key.
	Request *Signed `json:"request,omitempty"`
}

// Command kinds (SPEC §6).
const (
	KindShell            = "shell"
	KindRefreshInventory = "refreshInventory"
	KindCheckUpdates     = "checkUpdates"
	KindInstallUpdates   = "installUpdates"
	KindReboot           = "reboot"
	KindShutdown         = "shutdown"
	KindLockScreen       = "lockScreen"
	KindLimaCtl          = "limaCtl"
	KindInstallSSHKey    = "installSSHKey" // args: user, publicKey
	KindSetConfig        = "setConfig"
	KindResetConfig      = "resetConfig"
	// KindKillProcess: args pid, startedAt (unix seconds), signal term|kill (SPEC §29).
	KindKillProcess = "killProcess"
)

// Command is hub -> agent: this machine's command inside a signed batch.
type Command struct {
	CommandID string `json:"commandId"`
	Batch     Signed `json:"batch"`
}

type Cancel struct {
	CommandID string `json:"commandId"`
	Cancel    Signed `json:"cancel"`
}

type RequestInventory struct{}

// ---- HTTP ----

type EnrollRequest struct {
	EnrollmentToken string  `json:"enrollmentToken"`
	HardwareUUID    string  `json:"hardwareUUID"`
	Serial          string  `json:"serial"`
	Hostname        string  `json:"hostname"`
	OS              string  `json:"os,omitempty"`
	FirmwareUUID    *string `json:"firmwareUUID,omitempty"`
	MachineID       *string `json:"machineId,omitempty"`
}

type MergeRequest struct {
	From string `json:"from"`
}

type EnrollResponse struct {
	AgentID    string     `json:"agentId"`
	AgentToken string     `json:"agentToken"`
	HubID      string     `json:"hubId"`
	AdminKeys  []AdminKey `json:"adminKeys"`
	// KeySet is the hub's latest signed admin key set (absent before any,
	// and from older hubs). The agent takes roles only from it, after
	// verifying it against the keys it pins (SPEC §34.2).
	KeySet *Signed `json:"keySet,omitempty"`
}

// AgentAdminKeys is GET /agent/v1/admin-keys (for `paddock agent trust
// reset`): the approved keys, unsigned, and the latest signed key set,
// which the agent verifies before taking any role from it (SPEC §34.2).
type AgentAdminKeys struct {
	HubID     string     `json:"hubId"`
	AdminKeys []AdminKey `json:"adminKeys"`
	KeySet    *Signed    `json:"keySet,omitempty"`
}

type PairRequest struct {
	Code           string `json:"code"`
	AdminPublicKey string `json:"adminPublicKey"`
	DeviceName     string `json:"deviceName"`
	// Proof that the device holds the key: base64 DER ECDSA P-256 / SHA-256
	// signature by it over PairProofMessage(Code). Optional for a new key;
	// required to pair a key the hub already has again (SPEC §4.1), so a
	// pairing code and someone else's public key aren't enough to take over
	// that key's id.
	Proof string `json:"proof,omitempty"`
}

// PairProofMessage is what PairRequest.Proof signs: the code exactly as sent.
func PairProofMessage(code string) []byte { return []byte("paddock.pair.v1\n" + code) }

type PairResponse struct {
	AdminToken string `json:"adminToken"`
	AdminKeyID string `json:"adminKeyId"`
	HubID      string `json:"hubId"`
	Approved   bool   `json:"approved"`
	// The role hint of the pairing code (pending devices), shown while
	// waiting: "Expected role: Viewer". A hint only; the approver decides.
	RoleHint string `json:"roleHint,omitempty"`
}

// Command statuses (commandRecord.schema.json).
const (
	CmdQueued    = "queued"
	CmdSent      = "sent"
	CmdRunning   = "running"
	CmdSucceeded = "succeeded"
	CmdFailed    = "failed"
	CmdTimedOut  = "timedOut"
	CmdCancelled = "cancelled"
	CmdRejected  = "rejected"
	CmdExpired   = "expired"
)

type CommandRecord struct {
	ID              string          `json:"id"`
	BatchID         string          `json:"batchId"`
	MachineID       string          `json:"machineId"`
	Kind            string          `json:"kind"`
	Args            json.RawMessage `json:"args"`
	RunAs           string          `json:"runAs"`
	TimeoutSec      int             `json:"timeoutSec"`
	Status          string          `json:"status"`
	ExitCode        *int64          `json:"exitCode,omitempty"`
	Error           *string         `json:"error,omitempty"`
	Actor           string          `json:"actor"`
	CreatedAt       time.Time       `json:"createdAt"`
	AcceptedAt      *time.Time      `json:"acceptedAt,omitempty"`
	FinishedAt      *time.Time      `json:"finishedAt,omitempty"`
	DurationMs      *int64          `json:"durationMs,omitempty"`
	StdoutTruncated bool            `json:"stdoutTruncated"`
	StderrTruncated bool            `json:"stderrTruncated"`
}

type CommandDetail struct {
	Command CommandRecord `json:"command"`
	Stdout  string        `json:"stdout"`
	Stderr  string        `json:"stderr"`
}

type CommandsRequest struct {
	Batch          Signed `json:"batch"`
	QueueIfOffline bool   `json:"queueIfOffline,omitempty"`
	// ProposalID: this batch carries out an MCP proposal (SPEC §20); it must
	// match the proposal exactly.
	ProposalID string `json:"proposalId,omitempty"`
}

type CommandsResponse struct {
	BatchID  string          `json:"batchId"`
	Commands []CommandRecord `json:"commands"`
}

type AuditEntry struct {
	ID      int64           `json:"id"`
	At      time.Time       `json:"at"`
	Actor   string          `json:"actor"`
	Action  string          `json:"action"`
	Targets []string        `json:"targets"`
	Kind    *string         `json:"kind,omitempty"`
	Args    json.RawMessage `json:"args,omitempty"`
	Summary *string         `json:"summary,omitempty"`
}

type HubSettings struct {
	UnresponsiveAfterSec int `json:"unresponsiveAfterSec"`
	OfflineAfterSec      int `json:"offlineAfterSec"`
	DisconnectGraceSec   int `json:"disconnectGraceSec"`
	// Retention in days; 0 keeps everything (the default, and what hubs did
	// before these settings existed).
	CommandRetentionDays int `json:"commandRetentionDays"`
	AuditRetentionDays   int `json:"auditRetentionDays"`
	// VaultRequestNotifications: tell the notification channels when a
	// device asks for vault access. nil (older apps, older settings files) = on.
	VaultRequestNotifications *bool `json:"vaultRequestNotifications,omitempty"`
	// PublicIPLookup: agents look up their public IP and approximate location
	// with a third-party service (ipapi.co). Off by default: agents then
	// contact nothing but the hub.
	PublicIPLookup bool `json:"publicIPLookup,omitempty"`
	// NotifyLocalNetwork: notification channels may connect to loopback,
	// private and CGNAT addresses (a self-hosted ntfy or mail relay). Off by
	// default; only an owner changes it. Link-local never.
	NotifyLocalNetwork bool `json:"notifyLocalNetwork,omitempty"`
	// Name is the hub's own name (SPEC §9; see CleanHubName). In a PUT, nil
	// keeps the saved name (apps that predate it send none) and "" clears
	// it. GET always sends it ("" without one), so an app can tell a hub that
	// keeps a name from an older one.
	Name *string `json:"name,omitempty"`
}

// NotifiesVaultRequests: the setting with its default (on).
func (h HubSettings) NotifiesVaultRequests() bool {
	return h.VaultRequestNotifications == nil || *h.VaultRequestNotifications
}

// TailscaleStatus is the hub's node on the user's tailnet (SPEC §4.3).
type TailscaleStatus struct {
	Enabled  bool     `json:"enabled"`
	State    string   `json:"state"` // off, starting, needsLogin, needsApproval, running, error
	LoginURL string   `json:"loginURL,omitempty"`
	DNSName  string   `json:"dnsName,omitempty"`
	IPs      []string `json:"ips,omitempty"`
	Tailnet  string   `json:"tailnet,omitempty"`
	URL      string   `json:"url,omitempty"`
	Error    string   `json:"error,omitempty"`
}

type TailscaleDisableRequest struct {
	SignOut bool `json:"signOut"`
}

type EnrollmentTokenRequest struct {
	Uses             int     `json:"uses"`
	ExpiresInHours   int     `json:"expiresInHours"`
	ReplaceMachineID *string `json:"replaceMachineId,omitempty"`
	// Label names a long-lived token (a launch template, a golden image) so
	// admins can find and revoke it.
	Label *string `json:"label,omitempty"`
}

// Enrollment token limits: a token for a launch template or golden image
// may live a year and enroll many machines; revoke it when it leaks.
const (
	MaxEnrollmentTokenUses  = 100000
	MaxEnrollmentTokenHours = 24 * 366
	MaxEnrollmentLabelLen   = 80
)

type EnrollmentTokenResponse struct {
	// ID is the token's public id (between the et_ prefix and the dot), for revoking.
	ID               string    `json:"id,omitempty"`
	Token            string    `json:"token"`
	Uses             int       `json:"uses"`
	ExpiresAt        time.Time `json:"expiresAt"`
	ReplaceMachineID *string   `json:"replaceMachineId,omitempty"`
	Label            *string   `json:"label,omitempty"`
}

// EnrollmentTokenInfo is GET /api/v1/enrollment-tokens: a token that can
// still enroll machines (never its secret).
type EnrollmentTokenInfo struct {
	ID               string     `json:"id"`
	Label            *string    `json:"label,omitempty"`
	UsesRemaining    int        `json:"usesRemaining"`
	Used             int        `json:"used"`
	ExpiresAt        time.Time  `json:"expiresAt"`
	CreatedAt        time.Time  `json:"createdAt"`
	CreatedBy        *string    `json:"createdBy,omitempty"`
	LastUsedAt       *time.Time `json:"lastUsedAt,omitempty"`
	ReplaceMachineID *string    `json:"replaceMachineId,omitempty"`
}

// Machine is the admin API view of a machine (machine.schema.json).
// CloseReasonReplaced is the WebSocket close reason an agent gets when another
// connection with its identity took over.
const CloseReasonReplaced = "replaced by new connection"

type Machine struct {
	ID                 string     `json:"id"`
	HardwareUUID       string     `json:"hardwareUUID"`
	Serial             string     `json:"serial"`
	Hostname           string     `json:"hostname"`
	DisplayName        string     `json:"displayName"`
	Tags               []string   `json:"tags"`
	Notes              string     `json:"notes"`
	ScreenSharingHost  *string    `json:"screenSharingHost,omitempty"`
	Kind               string     `json:"kind"`
	OS                 *string    `json:"os,omitempty"`
	Status             string     `json:"status"`
	StatusChangedAt    *time.Time `json:"statusChangedAt,omitempty"`
	Activity           string     `json:"activity"`
	ConsoleUser        *string    `json:"consoleUser,omitempty"`
	IdleSeconds        *int64     `json:"idleSeconds,omitempty"`
	OSVersion          *string    `json:"osVersion,omitempty"`
	OSBuild            *string    `json:"osBuild,omitempty"`
	AgentVersion       *string    `json:"agentVersion,omitempty"`
	UptimeSec          *int64     `json:"uptimeSec,omitempty"`
	Load1              *float64   `json:"load1,omitempty"`
	Load5              *float64   `json:"load5,omitempty"`
	Load15             *float64   `json:"load15,omitempty"`
	MemoryPressure     *string    `json:"memoryPressure,omitempty"`
	DiskFreeBytes      *int64     `json:"diskFreeBytes,omitempty"`
	LastPowerEvent     *string    `json:"lastPowerEvent,omitempty"`
	FirstSeenAt        time.Time  `json:"firstSeenAt"`
	LastSeenAt         *time.Time `json:"lastSeenAt,omitempty"`
	LastHeartbeatAt    *time.Time `json:"lastHeartbeatAt,omitempty"`
	ConnectedAt        *time.Time `json:"connectedAt,omitempty"`
	DisconnectedAt     *time.Time `json:"disconnectedAt,omitempty"`
	LastBootAt         *time.Time `json:"lastBootAt,omitempty"`
	LastUserActivityAt *time.Time `json:"lastUserActivityAt,omitempty"`
	LastInventoryAt    *time.Time `json:"lastInventoryAt,omitempty"`
	// DuplicateAgentSince is set while two agents use this machine's identity
	// and keep replacing each other's connection (a cloned VM, an old service).
	DuplicateAgentSince *time.Time `json:"duplicateAgentSince,omitempty"`
	// Services: the watched services' latest states (hub memory; empty until
	// the agent reports after a hub restart).
	Services []ServiceState `json:"services,omitempty"`
	Files    []FileState    `json:"files,omitempty"`
	Ports    []PortState    `json:"ports,omitempty"`
	// Net: the latest heartbeat's cumulative interface counters (hub memory).
	Net *NetCounters `json:"net,omitempty"`
	// CPU, Memory, Disks: the latest heartbeat's (hub memory, like Services).
	CPU    *CPUUsage    `json:"cpu,omitempty"`
	Memory *MemoryUsage `json:"memory,omitempty"`
	Disks  []DiskUsage  `json:"disks,omitempty"`
	// DiskIO: the latest heartbeat's disk I/O rates (hub memory).
	DiskIO  *DiskIO        `json:"diskIO,omitempty"`
	Thermal *Thermal       `json:"thermal,omitempty"` // the latest heartbeat's temperatures and fans (hub memory)
	NoSleep *NoSleepStatus `json:"noSleep,omitempty"` // the latest heartbeat's No Sleep session (hub memory)
	Summary MachineSummary `json:"summary"`
}

type MachineSummary struct {
	PendingUpdates       int     `json:"pendingUpdates"`
	LimaRunning          int     `json:"limaRunning"`
	LimaTotal            int     `json:"limaTotal"`
	ScreenSharingEnabled *bool   `json:"screenSharingEnabled,omitempty"`
	RemoteLoginEnabled   *bool   `json:"remoteLoginEnabled,omitempty"`
	PrimaryIPv4          *string `json:"primaryIPv4,omitempty"`
	PrimaryInterface     *string `json:"primaryInterface,omitempty"`
	// TailscaleIPv4: the machine's Tailscale address, if it's on a tailnet.
	TailscaleIPv4   *string         `json:"tailscaleIPv4,omitempty"`
	Chip            *string         `json:"chip,omitempty"`
	ModelIdentifier *string         `json:"modelIdentifier,omitempty"`
	Arch            *string         `json:"arch,omitempty"`
	Virtualization  *Virtualization `json:"virtualization,omitempty"`
	DiskTotalBytes  *int64          `json:"diskTotalBytes,omitempty"` // system disk size (for free %)
	CPUCores        *int            `json:"cpuCores,omitempty"`
	// ReadOnly: the agent can't run commands (built without a runner).
	ReadOnly bool `json:"readOnly,omitempty"`
	// ContainerEngines: the machine's Docker and Podman engines and their
	// counts (from its inventory).
	ContainerEngines []ContainerEngine `json:"containerEngines,omitempty"`
	// RemoteDesktop: the machine's desktop servers (from its inventory).
	RemoteDesktop []RemoteDesktop `json:"remoteDesktop,omitempty"`
	// SSHHostKeys: the machine's SSH host keys (from its inventory), for pinning.
	SSHHostKeys []SSHHostKey `json:"sshHostKeys,omitempty"`
	// AgentInstall: how the agent is installed and whether it can update
	// itself (from its inventory; absent for older agents).
	AgentInstall *AgentInstall `json:"agentInstall,omitempty"`
	// PublicNetwork: public IP and approximate location (from its inventory;
	// only while the hub setting PublicIPLookup is on).
	PublicNetwork *PublicNetwork `json:"publicNetwork,omitempty"`
}

type MachineDetail struct {
	Machine   Machine    `json:"machine"`
	Inventory *Inventory `json:"inventory"`
}

type StatusEvent struct {
	MachineID string    `json:"machineId"`
	From      string    `json:"from"`
	To        string    `json:"to"`
	At        time.Time `json:"at"`
	Reason    string    `json:"reason"`
}

// ---- hub -> admin events ----

type MachineStatusEvent struct {
	From    string  `json:"from"`
	To      string  `json:"to"`
	Reason  string  `json:"reason"`
	Machine Machine `json:"machine"`
}

type MachineHeartbeatEvent struct {
	Machine Machine `json:"machine"`
}

type MachineInventoryEvent struct {
	MachineID   string    `json:"machineId"`
	CollectedAt time.Time `json:"collectedAt"`
}

type MachineRemovedEvent struct {
	MachineID string `json:"machineId"`
}

type CommandOutputEvent struct {
	CommandID string `json:"commandId"`
	MachineID string `json:"machineId"`
	Stream    string `json:"stream"`
	Seq       int64  `json:"seq"`
	Chunk     string `json:"chunk"`
}

type CommandResultEvent struct {
	Command CommandRecord `json:"command"`
}

// PayloadFor returns a pointer to a zero value of the payload type for an
// envelope type, or nil if the type is unknown.
func PayloadFor(typ string) any {
	switch typ {
	case TypeHello:
		return &Hello{}
	case TypeHeartbeat:
		return &Heartbeat{}
	case TypeInventory:
		return &Inventory{}
	case TypePower:
		return &Power{}
	case TypeCommandAccepted:
		return &CommandAccepted{}
	case TypeCommandOutput:
		return &CommandOutput{}
	case TypeCommandResult:
		return &CommandResult{}
	case TypeCommandRejected:
		return &CommandRejected{}
	case TypeCommandOutputEv:
		return &CommandOutputEvent{}
	case TypeCommandResultEv:
		return &CommandResultEvent{}
	case TypeBackfill:
		return &Backfill{}
	case TypeWelcome:
		return &Welcome{}
	case TypeAck:
		return &Ack{}
	case TypeCommand:
		return &Command{}
	case TypeCancel:
		return &Cancel{}
	case TypeRequestInventory:
		return &RequestInventory{}
	case TypeMachineStatus:
		return &MachineStatusEvent{}
	case TypeMachineHeartbeat:
		return &MachineHeartbeatEvent{}
	case TypeMachineInventory:
		return &MachineInventoryEvent{}
	case TypeMachineRemoved:
		return &MachineRemovedEvent{}
	case TypeAlarmChanged:
		return &AlarmChange{}
	case TypeAdminKeys:
		return &AdminKeysUpdate{}
	case TypeHubAddresses:
		return &HubAddresses{}
	case TypeWatch:
		return &Watch{}
	case TypeLiveHeartbeat:
		return &LiveHeartbeat{}
	case TypeTrafficWatch:
		return &TrafficWatch{}
	case TypeTrafficSample:
		return &TrafficSample{}
	case TypeProcessListRequest:
		return &ProcessListRequest{}
	case TypeProcessList:
		return &ProcessList{}
	case TypeContainerRequest:
		return &ContainerRequest{}
	case TypeContainerResponse:
		return &ContainerResponse{}
	case TypeMachineTraffic:
		return &MachineTraffic{}
	case TypeLoadTestChanged:
		return &LoadTestChanged{}
	case TypeSecrets:
		return &Secrets{}
	case TypeAdminDevicesChanged:
		return &AdminDevices{}
	case TypeVaultChanged:
		return &VaultChanged{}
	case TypeProposalChanged:
		return &Proposal{}
	case TypeNotificationPosted:
		return &Notification{}
	case TypeHubChanged:
		return &HubChanged{}
	}
	return nil
}

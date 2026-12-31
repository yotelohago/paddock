// Package store persists hub state. Store is the interface; SQLite is the v1 implementation.
package store

import (
	"context"
	"errors"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

var (
	ErrNotFound      = errors.New("not found")
	ErrTokenInvalid  = errors.New("token invalid, expired or used up")
	ErrIdentityInUse = errors.New("this machine's identity already belongs to another machine record")
	// ErrAlreadyEnrolled: the identifiers match an existing record, and the
	// request has neither a token bound to it nor its current agent token.
	ErrAlreadyEnrolled = errors.New("this machine is already enrolled")
	ErrConflict        = errors.New("conflict: state changed, reload and try again")
	// ErrKeyPaired: pairing a key the hub already has, without proof of
	// holding it (PairParams.Proven).
	ErrKeyPaired = errors.New("this admin key is already paired with this hub")
)

// Machine is the persisted machine row.
type Machine struct {
	ID                string
	HardwareUUID      string
	Serial            string
	Hostname          string
	DisplayName       string
	Tags              []string
	Notes             string
	ScreenSharingHost *string
	Kind              string
	OS                *string

	// Highest record seq stored for the agent's current state epoch.
	LastSeq  int64
	SeqEpoch *string

	OSVersion    *string
	OSBuild      *string
	AgentVersion *string

	Status          string
	StatusChangedAt *time.Time

	// latest heartbeat values
	ConsoleUser    *string
	IdleSeconds    *int64
	UptimeSec      *int64
	Load1          *float64
	MemoryPressure *string
	DiskFreeBytes  *int64

	LastPowerEvent   *string
	LastPowerEventAt *time.Time

	FirstSeenAt        time.Time
	LastSeenAt         *time.Time
	LastHeartbeatAt    *time.Time
	ConnectedAt        *time.Time
	DisconnectedAt     *time.Time
	LastBootAt         *time.Time
	LastUserActivityAt *time.Time
	LastInventoryAt    *time.Time
}

// Connected reports whether the current session is open (connected after the last disconnect).
func (m *Machine) Connected() bool {
	return m.ConnectedAt != nil && (m.DisconnectedAt == nil || m.ConnectedAt.After(*m.DisconnectedAt))
}

type TokenRecord struct {
	ID        string
	Salt      []byte
	Hash      []byte
	CreatedAt time.Time
}

type AgentToken struct {
	TokenRecord
	MachineID string
	RevokedAt *time.Time
}

type EnrollmentToken struct {
	TokenRecord
	UsesRemaining    int
	ExpiresAt        time.Time
	ReplaceMachineID *string // bound to an existing machine (replacement)
	Label            *string
	CreatedBy        *string
	Used             int
	LastUsedAt       *time.Time
}

type EnrollParams struct {
	NewMachineID     string // used when no existing machine matches
	HardwareUUID     string // primary identity
	FirmwareUUID     string // optional extra identifiers used for matching
	MachineID        string
	ReplaceMachineID string // take over this record (from a bound enrollment token)
	// ProvenMachineID: the record whose current agent token the request
	// presented (the same installation enrolling again). A record matched by
	// identifiers is taken over only with this or ReplaceMachineID: hardware
	// UUIDs, serials and machine-ids aren't secret.
	ProvenMachineID string
	Serial          string
	Hostname        string
	AgentToken      TokenRecord
	Now             time.Time
}

type StatusEvent struct {
	MachineID string
	From, To  string
	At        time.Time
	Reason    string
}

// Sample is a backfilled heartbeat or power record.
type Sample struct {
	MachineID string
	Seq       int64
	Type      string // heartbeat | power
	SampledAt time.Time
	Data      []byte // payload JSON
}

// MetricMinute: sums and counts of one machine's usage percentages during
// one minute (SPEC §29). A field's average is Sum/N; N 0 = not reported.
type MetricMinute struct {
	MachineID         string
	Minute            time.Time
	CPUN              int
	CPU, User, System float64
	IOWaitN           int
	IOWait            float64
	StealN            int
	Steal             float64
	MemN              int
	Mem               float64
	CacheN            int
	Cache             float64
	DiskN             int
	Disk              float64
	// Disk I/O rates (per second): bytes, and operations (counted apart,
	// as an OS may report bytes without operations).
	ION                   int
	IORead, IOWrite       float64
	IOOpsN                int
	IOReadOps, IOWriteOps float64
}

// TrafficMinute: bytes a machine moved during one minute (SPEC §22), over
// Secs seconds of heartbeat intervals.
type TrafficMinute struct {
	MachineID string
	Minute    time.Time
	RxBytes   int64
	TxBytes   int64
	Secs      float64
}

// LoadTest is a load-test recording (SPEC §23). Machines is
// []protocol.LoadTestMachine as JSON.
type LoadTest struct {
	ID         string
	Name       string
	Note       string
	Port       int
	Machines   []byte
	CreatedBy  string
	StartedAt  time.Time
	EndsBy     time.Time
	EndedAt    *time.Time
	StopReason string
	Samples    int // filled by Get/List
}

// LoadTestSample: one second of one machine (Data: protocol.LoadTestPoint JSON).
type LoadTestSample struct {
	TestID    string
	MachineID string
	At        time.Time
	Data      []byte
}

// Interval is a closed time range.
type Interval struct{ Start, End time.Time }

type Store interface {
	CreateEnrollmentToken(ctx context.Context, t EnrollmentToken) error
	// ConsumeEnrollmentToken decrements uses if verify(token) is true and it is unexpired.
	ConsumeEnrollmentToken(ctx context.Context, id string, now time.Time, verify func(TokenRecord) bool) (EnrollmentToken, error)
	// ListEnrollmentTokens returns the tokens that can still enroll a machine.
	ListEnrollmentTokens(ctx context.Context, now time.Time) ([]EnrollmentToken, error)
	// DeleteEnrollmentToken revokes a token (ErrNotFound when there's none).
	DeleteEnrollmentToken(ctx context.Context, id string) (EnrollmentToken, error)

	// EnrollMachine creates or re-enrolls a machine (matched on any of its identifiers,
	// or the bound ReplaceMachineID), revokes its old agent tokens and stores the new one.
	// Returns the machine ID. A matched record whose agent has connected,
	// without ReplaceMachineID or ProvenMachineID for it, is ErrAlreadyEnrolled.
	EnrollMachine(ctx context.Context, p EnrollParams) (string, error)
	GetAgentToken(ctx context.Context, id string) (AgentToken, error)

	GetMachine(ctx context.Context, id string) (Machine, error)
	ListMachines(ctx context.Context) ([]Machine, error)
	// UpdateMachine runs fn on the current row inside a transaction and saves the result.
	UpdateMachine(ctx context.Context, id string, fn func(*Machine) error) (Machine, error)
	DeleteMachine(ctx context.Context, id string) error
	// MergeMachines folds `from` into `keep`: history and commands move over, empty
	// names/tags/notes/remote host are taken from `from`, then `from` is deleted.
	MergeMachines(ctx context.Context, keep, from string) error
	// MarkAllDisconnected closes sessions left open by a previous hub process.
	MarkAllDisconnected(ctx context.Context, now time.Time) error

	SetInventory(ctx context.Context, machineID string, collectedAt time.Time, data []byte) error
	GetInventory(ctx context.Context, machineID string) ([]byte, error)

	AddStatusEvent(ctx context.Context, e StatusEvent) error
	// ReplaceStatusEvents deletes events with the given reason strictly inside (from, to) and inserts evs.
	ReplaceStatusEvents(ctx context.Context, machineID string, from, to time.Time, reason string, evs []StatusEvent) error

	// InsertSamples stores samples, ignoring duplicates (same machine+seq).
	InsertSamples(ctx context.Context, samples []Sample) error
	ListSamples(ctx context.Context, machineID string, from, to time.Time) ([]Sample, error)
	// PruneSamples drops samples and minute rows older than before, and any
	// dated after after (an agent's clock far ahead).
	PruneSamples(ctx context.Context, before, after time.Time) error
	// AddTrafficMinutes adds bytes and seconds to each machine's minute (creating it).
	AddTrafficMinutes(ctx context.Context, rows []TrafficMinute) error
	ListTrafficMinutes(ctx context.Context, machineID string, from, to time.Time) ([]TrafficMinute, error)
	// AddMetricMinute adds one heartbeat's sums and counts to its minute (creating it).
	AddMetricMinute(ctx context.Context, m MetricMinute) error
	ListMetricMinutes(ctx context.Context, machineID string, from, to time.Time) ([]MetricMinute, error)
	// RollupHours recomputes the hourly traffic and metrics from the minutes
	// of every hour that starts at or after from (SPEC §29 step 3).
	RollupHours(ctx context.Context, from time.Time) error
	// Hourly rows use the minute types with Minute = the hour's start.
	ListTrafficHours(ctx context.Context, machineID string, from, to time.Time) ([]TrafficMinute, error)
	ListMetricHours(ctx context.Context, machineID string, from, to time.Time) ([]MetricMinute, error)
	PruneHours(ctx context.Context, before time.Time) error

	CreateLoadTest(ctx context.Context, t LoadTest) error
	GetLoadTest(ctx context.Context, id string) (LoadTest, error)
	// ListLoadTests: newest first.
	ListLoadTests(ctx context.Context) ([]LoadTest, error)
	// EndLoadTest sets the end once (ErrNotFound when missing or already ended).
	EndLoadTest(ctx context.Context, id string, at time.Time, reason string) (LoadTest, error)
	DeleteLoadTest(ctx context.Context, id string) error
	// AddLoadTestSamples ignores duplicates and samples of deleted recordings.
	AddLoadTestSamples(ctx context.Context, samples []LoadTestSample) error
	// ListLoadTestSamples: by machine, then time.
	ListLoadTestSamples(ctx context.Context, testID string) ([]LoadTestSample, error)
	PruneCommands(ctx context.Context, before time.Time) (int64, error)
	PruneAudit(ctx context.Context, before time.Time) (int64, error)
	PrunePairingCodes(ctx context.Context, before time.Time) (int64, error)

	// StartHubSession records a hub start and returns the session id and the time the
	// previous session was last known alive (nil on first start).
	StartHubSession(ctx context.Context, now time.Time) (id int64, prevAlive *time.Time, err error)
	TouchHubSession(ctx context.Context, id int64, now time.Time) error
	StopHubSession(ctx context.Context, id int64, now time.Time) error
	// HubDowntime returns the gaps between hub sessions that overlap [from, to].
	HubDowntime(ctx context.Context, from, to time.Time) ([]Interval, error)
	ListStatusEvents(ctx context.Context, machineID string, since time.Time) ([]StatusEvent, error)
	PruneStatusEvents(ctx context.Context, before time.Time) error

	// Pairing and admin keys (M3).
	CreatePairingCode(ctx context.Context, rec TokenRecord, expires time.Time, roleHint string) error
	// LivePairingCodes: ids of unused, unexpired codes. ExpirePairingCode ends one now.
	LivePairingCodes(ctx context.Context, now time.Time) ([]string, error)
	ExpirePairingCode(ctx context.Context, id string, now time.Time) error
	Pair(ctx context.Context, p PairParams) (approved bool, roleHint string, err error)
	ListAdminKeys(ctx context.Context) ([]AdminKey, error)
	GetAdminToken(ctx context.Context, id string) (AdminToken, error)
	// RetireOlderAdminTokens ends the other tokens of id's key issued before it
	// (the device paired again and uses its new token now).
	RetireOlderAdminTokens(ctx context.Context, id string, now time.Time) (int64, error)

	// Signed command batches (M3).
	CreateBatch(ctx context.Context, b Batch, cmds []Command) error
	GetBatch(ctx context.Context, id string) (Batch, error)
	GetCommand(ctx context.Context, id string) (Command, error)
	ListCommands(ctx context.Context, f CommandFilter) ([]Command, error)
	UpdateCommand(ctx context.Context, id string, fn func(*Command) error) (Command, error)
	ExpireQueued(ctx context.Context, now time.Time) ([]string, error)
	AppendOutput(ctx context.Context, commandID, stream string, seq int64, chunk string, at time.Time) (bool, error)
	GetOutput(ctx context.Context, commandID string) (stdout, stderr string, err error)
	AddAudit(ctx context.Context, a Audit) error
	ListAudit(ctx context.Context, limit int) ([]Audit, error)
	ListAuditByAction(ctx context.Context, action string, limit int) ([]Audit, error)

	// Admin key sets (SPEC §10).
	CurrentKeySet(ctx context.Context) (version int, signed *protocol.Signed, err error)
	// ApplyKeySet stores set `version` (must be the current version + 1) and makes
	// exactly the keys in roles the approved ones, with those roles and access (SPEC §34.2, §34.4).
	ApplyKeySet(ctx context.Context, version int, signed protocol.Signed, roles map[string]KeyRights, now time.Time) error
	// SyncRoles sets the approved keys' roles, access and token scopes (at start).
	SyncRoles(ctx context.Context, roles map[string]KeyRights) error
	// ListKeySets returns the signed key sets with a version above after, oldest first.
	ListKeySets(ctx context.Context, after int) ([]protocol.Signed, error)
	ResetAdminKeys(ctx context.Context, keep []string, now time.Time) error
	// DeclineAdminKey revokes a pending (never approved) key.
	DeclineAdminKey(ctx context.Context, keyID string, now time.Time) error

	// Alarms (SPEC §21).
	ListAlarmRules(ctx context.Context) ([]protocol.AlarmRule, error)
	GetAlarmRule(ctx context.Context, id string) (protocol.AlarmRule, error)
	PutAlarmRule(ctx context.Context, r protocol.AlarmRule) error // insert or replace
	DeleteAlarmRule(ctx context.Context, id string) error
	ListAlarms(ctx context.Context) ([]protocol.Alarm, error)
	PutAlarm(ctx context.Context, a protocol.Alarm) error
	DeleteAlarm(ctx context.Context, ruleID, machineID string) error
	AddAlarmEvent(ctx context.Context, e protocol.AlarmEvent) error
	ListAlarmEvents(ctx context.Context, machineID string, limit int) ([]protocol.AlarmEvent, error)
	PruneAlarmEvents(ctx context.Context, before time.Time) error

	// Machine secrets (SPEC §26). PutMachineSecret stores only a newer
	// version than the one held and reports whether it did.
	PutMachineSecret(ctx context.Context, m MachineSecret) (bool, error)
	// ListMachineSecrets: one machine's, or all when machineID is "".
	ListMachineSecrets(ctx context.Context, machineID string) ([]MachineSecret, error)

	// MCP tokens (SPEC §20).
	CreateMCPToken(ctx context.Context, t MCPToken) error
	GetMCPToken(ctx context.Context, id string) (MCPToken, error)
	ListMCPTokens(ctx context.Context) ([]MCPToken, error)
	RevokeMCPToken(ctx context.Context, id string, now time.Time) error
	TouchMCPToken(ctx context.Context, id string, now time.Time) error
	CreateProposal(ctx context.Context, p Proposal) error
	GetProposal(ctx context.Context, id string) (Proposal, error)
	ListProposals(ctx context.Context, status string, limit int) ([]Proposal, error)
	CountPendingProposals(ctx context.Context, tokenID string) (int, error)
	DecideProposal(ctx context.Context, id string, d ProposalDecision) (Proposal, error)
	ExpireProposals(ctx context.Context, now time.Time) ([]Proposal, error)

	Ping(ctx context.Context) error
	Close() error
}

// MachineSecret is a stored delivery: signed bundle, this machine's
// ciphertext, and the non-secret fields for listing.
type MachineSecret struct {
	MachineID  string
	Name       string
	Version    int64
	Removed    bool
	Bundle     protocol.Signed
	Ciphertext string
	Format     string
	EnvName    string
	Owner      string
	Restart    string
	Actor      string
	UpdatedAt  time.Time
}

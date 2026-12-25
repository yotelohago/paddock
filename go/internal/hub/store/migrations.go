package store

// migrations are applied in order; never edit one that has shipped, append a new one.
// Times are stored as INTEGER unix milliseconds (UTC).
var migrations = []string{
	// 1: initial schema (M1). Command/audit tables are created now so M3 needs no schema change.
	`
CREATE TABLE machines (
	id                     TEXT PRIMARY KEY,
	hardware_uuid          TEXT NOT NULL UNIQUE,
	serial                 TEXT NOT NULL DEFAULT '',
	hostname               TEXT NOT NULL DEFAULT '',
	display_name           TEXT NOT NULL DEFAULT '',
	tags                   TEXT NOT NULL DEFAULT '[]',
	notes                  TEXT NOT NULL DEFAULT '',
	screen_sharing_host    TEXT,
	kind                   TEXT NOT NULL DEFAULT 'mac',
	mdm_enrolled           INTEGER NOT NULL DEFAULT 0,
	mdm_device_id          TEXT,
	os_version             TEXT,
	os_build               TEXT,
	agent_version          TEXT,
	status                 TEXT NOT NULL DEFAULT 'neverSeen',
	status_changed_at      INTEGER,
	console_user           TEXT,
	idle_seconds           INTEGER,
	uptime_sec             INTEGER,
	load1                  REAL,
	memory_pressure        TEXT,
	disk_free_bytes        INTEGER,
	last_power_event       TEXT,
	last_power_event_at    INTEGER,
	first_seen_at          INTEGER NOT NULL,
	last_seen_at           INTEGER,
	last_heartbeat_at      INTEGER,
	connected_at           INTEGER,
	disconnected_at        INTEGER,
	last_boot_at           INTEGER,
	last_user_activity_at  INTEGER,
	last_inventory_at      INTEGER
);
CREATE INDEX machines_serial ON machines(serial);

CREATE TABLE agent_tokens (
	id          TEXT PRIMARY KEY,
	machine_id  TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	salt        BLOB NOT NULL,
	hash        BLOB NOT NULL,
	created_at  INTEGER NOT NULL,
	revoked_at  INTEGER
);
CREATE INDEX agent_tokens_machine ON agent_tokens(machine_id);

CREATE TABLE enrollment_tokens (
	id              TEXT PRIMARY KEY,
	salt            BLOB NOT NULL,
	hash            BLOB NOT NULL,
	uses_remaining  INTEGER NOT NULL,
	expires_at      INTEGER NOT NULL,
	created_at      INTEGER NOT NULL
);

CREATE TABLE inventory (
	machine_id    TEXT PRIMARY KEY REFERENCES machines(id) ON DELETE CASCADE,
	collected_at  INTEGER NOT NULL,
	data          TEXT NOT NULL
);

CREATE TABLE status_events (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	machine_id  TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	from_status TEXT NOT NULL,
	to_status   TEXT NOT NULL,
	at          INTEGER NOT NULL,
	reason      TEXT NOT NULL
);
CREATE INDEX status_events_machine_at ON status_events(machine_id, at);
CREATE INDEX status_events_at ON status_events(at);

CREATE TABLE commands (
	id                TEXT PRIMARY KEY,
	batch_id          TEXT NOT NULL,
	machine_id        TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	kind              TEXT NOT NULL,
	args              TEXT NOT NULL DEFAULT '{}',
	run_as            TEXT NOT NULL,
	timeout_sec       INTEGER NOT NULL,
	status            TEXT NOT NULL,
	exit_code         INTEGER,
	error             TEXT,
	created_at        INTEGER NOT NULL,
	queued_until      INTEGER,
	accepted_at       INTEGER,
	finished_at       INTEGER,
	duration_ms       INTEGER,
	stdout_truncated  INTEGER NOT NULL DEFAULT 0,
	stderr_truncated  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX commands_machine ON commands(machine_id, created_at);
CREATE INDEX commands_batch ON commands(batch_id);

CREATE TABLE command_output (
	command_id  TEXT NOT NULL REFERENCES commands(id) ON DELETE CASCADE,
	stream      TEXT NOT NULL,
	seq         INTEGER NOT NULL,
	chunk       TEXT NOT NULL,
	at          INTEGER NOT NULL,
	PRIMARY KEY (command_id, stream, seq)
);

CREATE TABLE audit_log (
	id       INTEGER PRIMARY KEY AUTOINCREMENT,
	at       INTEGER NOT NULL,
	actor    TEXT NOT NULL,
	action   TEXT NOT NULL,
	targets  TEXT NOT NULL DEFAULT '[]',
	kind     TEXT,
	args     TEXT,
	summary  TEXT
);
CREATE INDEX audit_log_at ON audit_log(at);
`,
	// 2: M2 agent protocol v2 (approved in SPEC §15): per-agent persistent seq,
	// OS, backfilled samples, hub run sessions (for "unknown" periods).
	`
ALTER TABLE machines ADD COLUMN os TEXT;
ALTER TABLE machines ADD COLUMN last_seq INTEGER NOT NULL DEFAULT 0;
ALTER TABLE machines ADD COLUMN seq_epoch TEXT;

CREATE TABLE samples (
	machine_id  TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	seq         INTEGER NOT NULL,
	type        TEXT NOT NULL,
	sampled_at  INTEGER NOT NULL,
	data        TEXT NOT NULL,
	PRIMARY KEY (machine_id, seq)
);
CREATE INDEX samples_machine_at ON samples(machine_id, sampled_at);

CREATE TABLE hub_sessions (
	id             INTEGER PRIMARY KEY AUTOINCREMENT,
	started_at     INTEGER NOT NULL,
	last_alive_at  INTEGER NOT NULL,
	stopped_at     INTEGER
);
`,
	// 3: M3 pairing, admin keys/tokens and signed command batches (SPEC §15).
	`
CREATE TABLE admin_keys (
	key_id       TEXT PRIMARY KEY,
	public_key   TEXT NOT NULL,
	device_name  TEXT NOT NULL,
	approved     INTEGER NOT NULL,
	created_at   INTEGER NOT NULL,
	revoked_at   INTEGER
);

CREATE TABLE admin_tokens (
	id          TEXT PRIMARY KEY,
	key_id      TEXT NOT NULL REFERENCES admin_keys(key_id) ON DELETE CASCADE,
	salt        BLOB NOT NULL,
	hash        BLOB NOT NULL,
	created_at  INTEGER NOT NULL,
	revoked_at  INTEGER
);

CREATE TABLE pairing_codes (
	id          TEXT PRIMARY KEY,
	salt        BLOB NOT NULL,
	hash        BLOB NOT NULL,
	expires_at  INTEGER NOT NULL,
	used_at     INTEGER,
	created_at  INTEGER NOT NULL
);

CREATE TABLE command_batches (
	batch_id          TEXT PRIMARY KEY,
	payload           TEXT NOT NULL,
	key_id            TEXT NOT NULL,
	signature         TEXT NOT NULL,
	kind              TEXT NOT NULL,
	actor             TEXT NOT NULL,
	queue_if_offline  INTEGER NOT NULL,
	created_at        INTEGER NOT NULL,
	expires_at        INTEGER NOT NULL
);
CREATE INDEX commands_status ON commands(status);
`,
	// 4: machine identity matching and replacement (approved 2026-12-08).
	`
ALTER TABLE machines ADD COLUMN firmware_uuid TEXT;
ALTER TABLE machines ADD COLUMN machine_id TEXT;
CREATE INDEX machines_firmware_uuid ON machines(firmware_uuid);
CREATE INDEX machines_machine_id ON machines(machine_id);
ALTER TABLE enrollment_tokens ADD COLUMN replace_machine_id TEXT;
`,
	// 5: M7 alarms (SPEC §21). Rules (fleet defaults have machine_id NULL), the
	// current state of each pending/firing alarm, and the alarm history. Three
	// fleet defaults are seeded; admins can change or disable them.
	`
CREATE TABLE alarm_rules (
	id          TEXT PRIMARY KEY,
	machine_id  TEXT REFERENCES machines(id) ON DELETE CASCADE,
	metric      TEXT NOT NULL,
	op          TEXT NOT NULL,
	threshold   REAL NOT NULL,
	for_sec     INTEGER NOT NULL,
	severity    TEXT NOT NULL,
	enabled     INTEGER NOT NULL,
	created_at  INTEGER NOT NULL,
	updated_at  INTEGER NOT NULL
);
CREATE INDEX alarm_rules_machine ON alarm_rules(machine_id);

CREATE TABLE alarm_states (
	rule_id          TEXT NOT NULL REFERENCES alarm_rules(id) ON DELETE CASCADE,
	machine_id       TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	state            TEXT NOT NULL,
	value            REAL,
	since            INTEGER NOT NULL,
	fired_at         INTEGER,
	clearing_since   INTEGER,
	acknowledged_at  INTEGER,
	acknowledged_by  TEXT,
	snoozed_until    INTEGER,
	PRIMARY KEY (rule_id, machine_id)
);

CREATE TABLE alarm_events (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	rule_id     TEXT NOT NULL,
	machine_id  TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	kind        TEXT NOT NULL,
	at          INTEGER NOT NULL,
	metric      TEXT NOT NULL,
	severity    TEXT NOT NULL,
	value       REAL,
	actor       TEXT
);
CREATE INDEX alarm_events_machine_at ON alarm_events(machine_id, at);
CREATE INDEX alarm_events_at ON alarm_events(at);

INSERT INTO alarm_rules(id, machine_id, metric, op, threshold, for_sec, severity, enabled, created_at, updated_at) VALUES
	('default-offline',   NULL, 'offline',         '>=', 1,  600, 'critical', 1, CAST(strftime('%s','now') AS INTEGER) * 1000, CAST(strftime('%s','now') AS INTEGER) * 1000),
	('default-disk',      NULL, 'diskFreePercent', '<',  10, 300, 'warning',  1, CAST(strftime('%s','now') AS INTEGER) * 1000, CAST(strftime('%s','now') AS INTEGER) * 1000),
	('default-memory',    NULL, 'memoryPressure',  '>=', 2,  300, 'warning',  1, CAST(strftime('%s','now') AS INTEGER) * 1000, CAST(strftime('%s','now') AS INTEGER) * 1000);
`,
	// 6: M7 admin devices (SPEC §4.1, §10): every signed admin key set, newest
	// = highest version. Agents get the latest; it can only be signed by an
	// already trusted admin key, never created by the hub.
	`
CREATE TABLE admin_keysets (
	version     INTEGER PRIMARY KEY,
	payload     TEXT NOT NULL,
	key_id      TEXT NOT NULL,
	signature   TEXT NOT NULL,
	created_at  INTEGER NOT NULL
);
`,
	// 7: C1 service alarms: a service rule names the service (target), the
	// states that fire it (comma-separated) and the no-CPU time for
	// notResponding (stall_sec). Other rules leave them NULL/0.
	`
ALTER TABLE alarm_rules ADD COLUMN target TEXT;
ALTER TABLE alarm_rules ADD COLUMN states TEXT;
ALTER TABLE alarm_rules ADD COLUMN stall_sec INTEGER NOT NULL DEFAULT 0;
`,
	// 8: M12 machine secrets (SPEC §26): the latest admin-signed bundle per
	// machine and name, with that machine's ciphertext. The hub can't read
	// values; meta holds the non-secret destination fields for the app.
	`
CREATE TABLE machine_secrets (
	machine_id  TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	name        TEXT NOT NULL,
	version     INTEGER NOT NULL,
	removed     INTEGER NOT NULL DEFAULT 0,
	bundle      TEXT NOT NULL,
	ciphertext  TEXT,
	meta        TEXT NOT NULL,
	actor       TEXT NOT NULL,
	updated_at  INTEGER NOT NULL,
	PRIMARY KEY (machine_id, name)
);
`,
	// 9: M9 LLM access (SPEC §20): MCP tokens, salted SHA-256 like the other
	// tokens; scopes comma-separated; revoked rows are kept for the audit.
	`
CREATE TABLE mcp_tokens (
	id            TEXT PRIMARY KEY,
	name          TEXT NOT NULL,
	salt          BLOB NOT NULL,
	hash          BLOB NOT NULL,
	scopes        TEXT NOT NULL,
	created_at    INTEGER NOT NULL,
	expires_at    INTEGER NOT NULL,
	last_used_at  INTEGER,
	revoked_at    INTEGER
);
`,
	// 10: M9 phase 2 (SPEC §20): commands proposed by MCP clients. Nothing
	// runs from here: an admin signs a matching batch in the app.
	`
CREATE TABLE mcp_proposals (
	id           TEXT PRIMARY KEY,
	token_id     TEXT NOT NULL,
	token_name   TEXT NOT NULL,
	machine_ids  TEXT NOT NULL,
	kind         TEXT NOT NULL,
	args         TEXT NOT NULL,
	run_as       TEXT NOT NULL,
	timeout_sec  INTEGER NOT NULL,
	reason       TEXT NOT NULL,
	status       TEXT NOT NULL,
	created_at   INTEGER NOT NULL,
	expires_at   INTEGER NOT NULL,
	decided_at   INTEGER,
	decided_by   TEXT,
	batch_id     TEXT,
	note         TEXT
);
CREATE INDEX mcp_proposals_status ON mcp_proposals(status, created_at);
`,
	// 11: long-lived enrollment tokens (launch templates, golden images;
	// approved 2026-12-17): a label, who made it, and how often it was used,
	// so admins can find and revoke them.
	`
ALTER TABLE enrollment_tokens ADD COLUMN label TEXT;
ALTER TABLE enrollment_tokens ADD COLUMN created_by TEXT;
ALTER TABLE enrollment_tokens ADD COLUMN used INTEGER NOT NULL DEFAULT 0;
ALTER TABLE enrollment_tokens ADD COLUMN last_used_at INTEGER;
`,
	// 12: M10 traffic history (SPEC §22; approved 2026-12-17): bytes moved
	// per machine per minute, from the heartbeats' interface counters.
	// Pruned with the other samples.
	`
CREATE TABLE traffic_minutes (
	machine_id  TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	minute      INTEGER NOT NULL,
	rx_bytes    INTEGER NOT NULL,
	tx_bytes    INTEGER NOT NULL,
	secs        REAL NOT NULL,
	PRIMARY KEY (machine_id, minute)
);
`,
	// 13: M11 load-test recordings (SPEC §23; approved 2026-12-17): the
	// recording and its 1-second samples (LoadTestPoint JSON). Samples don't
	// reference machines, so a report outlives a removed machine; they go
	// with their recording. Kept until an admin deletes the recording.
	`
CREATE TABLE load_tests (
	id          TEXT PRIMARY KEY,
	name        TEXT NOT NULL,
	note        TEXT NOT NULL DEFAULT '',
	port        INTEGER NOT NULL,
	machines    TEXT NOT NULL,
	created_by  TEXT NOT NULL,
	started_at  INTEGER NOT NULL,
	ends_by     INTEGER NOT NULL,
	ended_at    INTEGER,
	stop_reason TEXT
);
CREATE TABLE load_test_samples (
	test_id     TEXT NOT NULL REFERENCES load_tests(id) ON DELETE CASCADE,
	machine_id  TEXT NOT NULL,
	at          INTEGER NOT NULL,
	data        TEXT NOT NULL,
	PRIMARY KEY (test_id, machine_id, at)
);
`,
	// 14: machine metrics history (SPEC §29; approved 2026-12-20): per
	// machine per minute, the sums and counts of the heartbeats' CPU, memory
	// and system-disk percentages (averages = sum / count; a count of 0 means
	// not reported). Pruned with the other samples.
	`
CREATE TABLE metric_minutes (
	machine_id  TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	minute      INTEGER NOT NULL,
	cpu_n       INTEGER NOT NULL DEFAULT 0,
	cpu         REAL NOT NULL DEFAULT 0,
	user        REAL NOT NULL DEFAULT 0,
	system      REAL NOT NULL DEFAULT 0,
	iowait_n    INTEGER NOT NULL DEFAULT 0,
	iowait      REAL NOT NULL DEFAULT 0,
	steal_n     INTEGER NOT NULL DEFAULT 0,
	steal       REAL NOT NULL DEFAULT 0,
	mem_n       INTEGER NOT NULL DEFAULT 0,
	mem         REAL NOT NULL DEFAULT 0,
	cache_n     INTEGER NOT NULL DEFAULT 0,
	cache       REAL NOT NULL DEFAULT 0,
	disk_n      INTEGER NOT NULL DEFAULT 0,
	disk        REAL NOT NULL DEFAULT 0,
	PRIMARY KEY (machine_id, minute)
);
`,
	// 15: a year of history (SPEC §29 step 3; approved 2026-12-20): the
	// per-minute traffic and metrics rolled up per hour (same columns,
	// recomputed from the minutes while they exist), kept 365 days.
	`
CREATE TABLE traffic_hours (
	machine_id  TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	hour        INTEGER NOT NULL,
	rx_bytes    INTEGER NOT NULL,
	tx_bytes    INTEGER NOT NULL,
	secs        REAL NOT NULL,
	PRIMARY KEY (machine_id, hour)
);
CREATE TABLE metric_hours (
	machine_id  TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	hour        INTEGER NOT NULL,
	cpu_n       INTEGER NOT NULL DEFAULT 0,
	cpu         REAL NOT NULL DEFAULT 0,
	user        REAL NOT NULL DEFAULT 0,
	system      REAL NOT NULL DEFAULT 0,
	iowait_n    INTEGER NOT NULL DEFAULT 0,
	iowait      REAL NOT NULL DEFAULT 0,
	steal_n     INTEGER NOT NULL DEFAULT 0,
	steal       REAL NOT NULL DEFAULT 0,
	mem_n       INTEGER NOT NULL DEFAULT 0,
	mem         REAL NOT NULL DEFAULT 0,
	cache_n     INTEGER NOT NULL DEFAULT 0,
	cache       REAL NOT NULL DEFAULT 0,
	disk_n      INTEGER NOT NULL DEFAULT 0,
	disk        REAL NOT NULL DEFAULT 0,
	PRIMARY KEY (machine_id, hour)
);
`,
	// 16: disk I/O history (approved 2026-12-22): the heartbeats' disk I/O rates
	// (bytes and operations per second, summed over physical disks) kept
	// with the other per-minute metrics and their hourly rollup, as sums and
	// counts like the rest (average = sum / count; count 0 = not reported).
	// Additive: existing rows read as "not reported".
	`
ALTER TABLE metric_minutes ADD COLUMN io_n INTEGER NOT NULL DEFAULT 0;
ALTER TABLE metric_minutes ADD COLUMN io_read REAL NOT NULL DEFAULT 0;
ALTER TABLE metric_minutes ADD COLUMN io_write REAL NOT NULL DEFAULT 0;
ALTER TABLE metric_minutes ADD COLUMN io_ops_n INTEGER NOT NULL DEFAULT 0;
ALTER TABLE metric_minutes ADD COLUMN io_read_ops REAL NOT NULL DEFAULT 0;
ALTER TABLE metric_minutes ADD COLUMN io_write_ops REAL NOT NULL DEFAULT 0;
ALTER TABLE metric_hours ADD COLUMN io_n INTEGER NOT NULL DEFAULT 0;
ALTER TABLE metric_hours ADD COLUMN io_read REAL NOT NULL DEFAULT 0;
ALTER TABLE metric_hours ADD COLUMN io_write REAL NOT NULL DEFAULT 0;
ALTER TABLE metric_hours ADD COLUMN io_ops_n INTEGER NOT NULL DEFAULT 0;
ALTER TABLE metric_hours ADD COLUMN io_read_ops REAL NOT NULL DEFAULT 0;
ALTER TABLE metric_hours ADD COLUMN io_write_ops REAL NOT NULL DEFAULT 0;
`,
	// 17: roles (SPEC §34.2; approved 2026-12-23). Each admin key's role in
	// the latest accepted signed key set (NULL: not in it: pending or
	// removed), and each admin token's hub scopes, derived from that role
	// (comma-separated; '' = none). Additive. Keys approved before roles are
	// owners, so nothing changes until roles are assigned; the hub derives
	// both again from the latest signed set at every start. A pairing code
	// may carry a role hint (pairing_codes.role), which a device paired with
	// it keeps while it waits (admin_keys.role_hint): shown to the approver,
	// never a grant.
	`
ALTER TABLE admin_keys ADD COLUMN role TEXT;
ALTER TABLE admin_keys ADD COLUMN role_hint TEXT;
ALTER TABLE pairing_codes ADD COLUMN role TEXT;
ALTER TABLE admin_tokens ADD COLUMN scopes TEXT NOT NULL DEFAULT '';
UPDATE admin_keys SET role = 'owner' WHERE approved = 1 AND revoked_at IS NULL;
UPDATE admin_tokens SET scopes = 'fleet,alarms,history,activity,vaultBlob,vaultWrite,operate,manageHub,manageAccess'
	WHERE revoked_at IS NULL AND key_id IN (SELECT key_id FROM admin_keys WHERE role = 'owner');
`,
	// 18: recovery resets (SPEC §34.2). When `paddock hub admins reset` keeps
	// a key, admin_keys.reset_at records it until the next signed key set:
	// meanwhile the hub checks key sets against the approved keys (the reset
	// ones, owners) rather than the last signed set, which no kept key may be
	// in. Additive; NULL everywhere = no reset pending.
	`
ALTER TABLE admin_keys ADD COLUMN reset_at INTEGER;
`,
	// 19: per-feature access (SPEC §34.4; approved 2026-12-25). Each admin
	// key's access in the latest accepted signed key set, as JSON grants
	// with groups resolved to agent ids (NULL: no access beyond its role's
	// preset, or not in the set). Additive; NULL everywhere = every key has
	// exactly its role, as before. The hub derives it again from the latest
	// signed set at every start, with the tokens' scopes.
	`
ALTER TABLE admin_keys ADD COLUMN access TEXT;
`,
}

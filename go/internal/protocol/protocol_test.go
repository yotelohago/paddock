package protocol

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const fixturesDir = "../../../protocol/fixtures"

func decodeStrict(t *testing.T, data []byte, v any) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		t.Fatalf("decode %T: %v", v, err)
	}
}

func TestDecodeEveryWSFixture(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(fixturesDir, "ws", "*.json"))
	if len(files) == 0 {
		t.Fatal("no ws fixtures found")
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			var env Envelope
			decodeStrict(t, data, &env)
			if env.V != Version {
				t.Fatalf("v = %d", env.V)
			}
			if !ulidRe.MatchString(env.ID) {
				t.Fatalf("id %q is not a ULID", env.ID)
			}
			p := PayloadFor(env.Type)
			if p == nil {
				t.Fatalf("unknown type %q", env.Type)
			}
			decodeStrict(t, env.Payload, p)
			if bf, ok := p.(*Backfill); ok {
				for _, r := range bf.Records {
					rp := PayloadFor(r.Type)
					if rp == nil || (r.Type != TypeHeartbeat && r.Type != TypePower) {
						t.Fatalf("bad backfill record type %q", r.Type)
					}
					decodeStrict(t, r.Payload, rp)
				}
			}
			// The file name must start with the type it holds.
			if !strings.HasPrefix(filepath.Base(f), env.Type+".") {
				t.Fatalf("fixture name %s does not match type %s", filepath.Base(f), env.Type)
			}
		})
	}
}

func TestDecodeEveryHTTPFixture(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(fixturesDir, "http", "*.json"))
	if len(files) == 0 {
		t.Fatal("no http fixtures found")
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			var v any
			switch name := strings.SplitN(filepath.Base(f), ".", 2)[0]; name {
			case "enrollRequest":
				v = &EnrollRequest{}
			case "enrollResponse":
				v = &EnrollResponse{}
			case "enrollmentTokenRequest":
				v = &EnrollmentTokenRequest{}
			case "enrollmentTokenResponse":
				v = &EnrollmentTokenResponse{}
			case "enrollmentTokenInfo":
				v = &EnrollmentTokenInfo{}
			case "machine":
				v = &Machine{}
			case "machineDetail":
				v = &MachineDetail{}
			case "statusEvent":
				v = &StatusEvent{}
			case "agentConfig":
				v = &AgentConfig{}
			case "hubSettings":
				v = &HubSettings{}
			case "adminKey":
				v = &AdminKey{}
			case "pairRequest":
				v = &PairRequest{}
			case "pairResponse":
				v = &PairResponse{}
			case "pairingCodeRequest":
				v = &PairingCodeRequest{}
			case "pairingCode":
				v = &PairingCode{}
			case "commandRecord":
				v = &CommandRecord{}
			case "commandDetail":
				v = &CommandDetail{}
			case "commandsRequest":
				v = &CommandsRequest{}
			case "commandsResponse":
				v = &CommandsResponse{}
			case "mergeRequest":
				v = &MergeRequest{}
			case "auditEntry":
				v = &AuditEntry{}
			case "tailscaleStatus":
				v = &TailscaleStatus{}
			case "tailscaleDisableRequest":
				v = &TailscaleDisableRequest{}
			case "alarmRule":
				v = &AlarmRule{}
			case "alarmRuleRequest":
				v = &AlarmRuleRequest{}
			case "alarm":
				v = &Alarm{}
			case "alarmActionRequest":
				v = &AlarmActionRequest{}
			case "alarmEvent":
				v = &AlarmEvent{}
			case "softwareMatch":
				v = &SoftwareMatch{}
			case "awsSettings":
				v = &AWSSettings{}
			case "awsCredentialsRequest":
				v = &AWSCredentialsRequest{}
			case "awsStatus":
				v = &AWSStatus{}
			case "secretPayload":
				v = &SecretPayload{}
			case "secretsRequest":
				v = &SecretsRequest{}
			case "secretAssignment":
				v = &SecretAssignment{}
			case "mcpToken":
				v = &MCPToken{}
			case "mcpTokenRequest":
				v = &MCPTokenRequest{}
			case "mcpTokenCreated":
				v = &MCPTokenCreated{}
			case "proposal":
				v = &Proposal{}
			case "vaultFile":
				v = &VaultFile{}
			case "backupRequest":
				v = &BackupRequest{}
			case "vaultHistory":
				v = &VaultHistory{}
			case "vaultRollbackRequest":
				v = &VaultRollbackRequest{}
			case "proposalRejection":
				v = &ProposalRejection{}
			case "adminDevices":
				v = &AdminDevices{}
			case "keySets":
				v = &KeySets{}
			case "notifySettings":
				v = &NotifySettings{}
			case "notifyTestRequest":
				v = &NotifyTestRequest{}
			case "notifyTestResult":
				v = &NotifyTestResult{}
			case "notifyRequest":
				v = &NotifyRequest{}
			case "notifyResponse":
				v = &NotifyResponse{}
			case "notification":
				v = &Notification{}
			case "notifyTokenRequest":
				v = &NotifyTokenRequest{}
			case "liveWatchRequest":
				v = &LiveWatchRequest{}
			case "liveWatchResponse":
				v = &LiveWatchResponse{}
			case "trafficWatchRequest":
				v = &TrafficWatchRequest{}
			case "trafficWatchResponse":
				v = &TrafficWatchResponse{}
			case "trafficHistory":
				v = &TrafficHistory{}
			case "metricsHistory":
				v = &MetricsHistory{}
			case "processList":
				v = &ProcessList{}
			case "containerResponse":
				v = &ContainerResponse{}
			case "containerArgs":
				v = &ContainerArgs{}
			case "containerEngine":
				v = &ContainerEngine{}
			case "loadTestStartRequest":
				v = &LoadTestStartRequest{}
			case "loadTest":
				v = &LoadTest{}
			case "loadTestList":
				v = &LoadTestList{}
			case "loadTestReport":
				v = &LoadTestReport{}
			case "loadTestSamples":
				v = &LoadTestSamples{}
			case "updateAgentArgs":
				v = &UpdateAgentArgs{}
			case "agentInstall":
				v = &AgentInstall{}
			case "wakeOnLanArgs":
				v = &WakeOnLanArgs{}
			case "wakeRelays":
				v = &WakeRelays{}
			case "noSleepArgs":
				v = &NoSleepArgs{}
			case "powerSettingsArgs":
				v = &PowerSettingsArgs{}
			case "hubInfo":
				v = &HubInfo{}
			default:
				t.Fatalf("no Go type for http fixture %q", name)
			}
			decodeStrict(t, data, v)
		})
	}
}

var ulidRe = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{26}$`)

// Windows exit codes are unsigned 32-bit (0xC0000005, an access violation, is
// 3221225477): the result and the record must carry them whole.
func TestWindowsExitCode(t *testing.T) {
	const want = 3221225477
	var res CommandResult
	var env Envelope
	data, _ := os.ReadFile(filepath.Join(fixturesDir, "ws", "commandResult.windows-crash.json"))
	decodeStrict(t, data, &env)
	decodeStrict(t, env.Payload, &res)
	if res.ExitCode == nil || int64(*res.ExitCode) != want {
		t.Fatalf("commandResult exitCode %v", res.ExitCode)
	}
	var ev CommandResultEvent
	data, _ = os.ReadFile(filepath.Join(fixturesDir, "ws", "command.result.windows-crash.json"))
	decodeStrict(t, data, &env)
	decodeStrict(t, env.Payload, &ev)
	var rec CommandRecord
	data, _ = os.ReadFile(filepath.Join(fixturesDir, "http", "commandRecord.windows-crash.json"))
	decodeStrict(t, data, &rec)
	for _, c := range []*CommandRecord{&ev.Command, &rec} {
		if c.ExitCode == nil || int64(*c.ExitCode) != want {
			t.Fatalf("commandRecord exitCode %v", c.ExitCode)
		}
	}
}

func TestULID(t *testing.T) {
	now := time.Date(2026, 12, 7, 22, 0, 0, 0, time.UTC)
	a, b := NewULID(now), NewULID(now.Add(time.Millisecond))
	if !ulidRe.MatchString(a) || !ulidRe.MatchString(b) {
		t.Fatalf("bad ulids %s %s", a, b)
	}
	if a[:10] >= b[:10] {
		t.Fatalf("timestamp prefix not increasing: %s %s", a, b)
	}
}

// The RFC 3339 vectors shared with the Swift and Kotlin tests: Go writes each
// date back as "go" (time.Time JSON in UTC: fractional seconds trimmed of
// zeros), and refuses every "reject" string except those marked goAccepts
// (encoding/json is laxer than the protocol there; the hub never writes them).
func TestDateVectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(fixturesDir, "dates", "rfc3339.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Description string `json:"description"`
		Vectors     []struct {
			In    string `json:"in"`
			Go    string `json:"go"`
			Swift string `json:"swift"`
		} `json:"vectors"`
		Reject []struct {
			In        string `json:"in"`
			Why       string `json:"why"`
			GoAccepts bool   `json:"goAccepts"`
		} `json:"reject"`
	}
	decodeStrict(t, data, &f)
	if len(f.Vectors) == 0 {
		t.Fatal("no date vectors")
	}
	for _, v := range f.Vectors {
		var tm time.Time
		if err := json.Unmarshal([]byte(`"`+v.In+`"`), &tm); err != nil {
			t.Errorf("%s: %v", v.In, err)
			continue
		}
		out, err := json.Marshal(tm.UTC())
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Trim(string(out), `"`); got != v.Go {
			t.Errorf("%s: Go writes %s, vector says %s", v.In, got, v.Go)
		}
		if v.Swift != "" {
			// Swift's Date holds microseconds: its form is the Go time rounded to µs.
			want := tm.UTC().Round(time.Microsecond)
			if s, _ := time.Parse(time.RFC3339Nano, v.Swift); !s.Equal(want) {
				t.Errorf("%s: swift form %s is not the time rounded to µs (%s)", v.In, v.Swift, want.Format(time.RFC3339Nano))
			}
		} else if tm.Nanosecond()%1000 != 0 {
			t.Errorf("%s: below a microsecond, so Swift can't write it back: add a swift form", v.In)
		}
	}
	if len(f.Reject) == 0 {
		t.Fatal("no reject vectors")
	}
	for _, v := range f.Reject {
		var tm time.Time
		err := json.Unmarshal([]byte(`"`+v.In+`"`), &tm)
		switch {
		case v.GoAccepts && err != nil:
			t.Errorf("%q (%s): Go now refuses it (%v): drop goAccepts", v.In, v.Why, err)
		case !v.GoAccepts && err == nil:
			t.Errorf("%q (%s): Go accepts it as %s", v.In, v.Why, tm.UTC().Format(time.RFC3339Nano))
		}
	}
}

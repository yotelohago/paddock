package aws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

type Settings = protocol.AWSSettings

// Service keeps the hub's AWS settings (<data>/aws.json) and the latest
// discovery, refreshed every few minutes and on demand.
type Service struct {
	path    string
	offline bool
	prov    *provider
	hc      *http.Client
	// Endpoint returns the base URL of an AWS service in a region.
	Endpoint func(service, region string) string
	// Machines maps "id:<instance id>" and "ip:<private ip>" to enrolled
	// machine ids, to match instances with agents.
	Machines func(ctx context.Context) map[string]string
	Now      func() time.Time

	mu       sync.Mutex
	settings Settings
	status   protocol.AWSStatus
	given    *givenCreds
	kick     chan struct{}
}

func defaultEndpoint(service, region string) string {
	return "https://" + service + "." + region + ".amazonaws.com"
}

// New loads settings from dir. getenv reads the hub's environment (with
// _FILE support); offline disables AWS entirely.
func New(dir string, getenv func(string) string, offline bool) (*Service, error) {
	hc := &http.Client{Timeout: 30 * time.Second}
	s := &Service{path: filepath.Join(dir, "aws.json"), offline: offline, hc: hc, Endpoint: defaultEndpoint, Now: time.Now,
		kick: make(chan struct{}, 1)}
	s.prov = &provider{given: s.givenNow, getenv: getenv, imdsURL: "http://169.254.169.254", client: &http.Client{Timeout: 3 * time.Second},
		sts: func(r string) string { return s.Endpoint("sts", r) }}
	if b, err := os.ReadFile(s.path); err == nil {
		var v Settings
		if json.Unmarshal(b, &v) == nil && v.Validate() == nil {
			s.settings = v
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	s.loadGiven()
	return s, nil
}

func (s *Service) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings
}

func (s *Service) PutSettings(v Settings) error {
	if err := v.Validate(); err != nil {
		return err
	}
	if v.Regions == nil {
		v.Regions = []string{}
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	s.mu.Lock()
	s.settings = v
	if !v.Enabled {
		s.status = protocol.AWSStatus{}
	}
	s.mu.Unlock()
	s.prov.forget()
	s.Kick()
	return nil
}

func (s *Service) Status() protocol.AWSStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.status
	st.Settings = s.settings
	st.Available = !s.offline
	if st.Instances == nil {
		st.Instances = []protocol.AWSInstance{}
	}
	if st.Settings.Regions == nil {
		st.Settings.Regions = []string{}
	}
	if s.given != nil {
		info := s.given.Info
		st.HubCredentials = &info
	}
	return st
}

// InstanceState is the EC2 state of the instance an enrolled machine runs
// on, from the last discovery, and when that discovery ran (ok false: no
// matched instance).
func (s *Service) InstanceState(machineID string) (state string, checked time.Time, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.settings.Enabled || s.status.LastRefresh == nil {
		return "", time.Time{}, false
	}
	for _, i := range s.status.Instances {
		if i.MachineID == machineID {
			return i.State, *s.status.LastRefresh, true
		}
	}
	return "", time.Time{}, false
}

// Kick asks for a refresh now.
func (s *Service) Kick() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// Run refreshes every interval while enabled.
func (s *Service) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		s.Refresh(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.kick:
		}
	}
}

// Refresh runs one discovery (no-op when disabled or offline).
func (s *Service) Refresh(ctx context.Context) {
	set := s.Settings()
	if !set.Enabled || s.offline || len(set.Regions) == 0 {
		return
	}
	now := s.Now()
	st := protocol.AWSStatus{RegionErrors: map[string]string{}}
	defer func() {
		t := now.UTC()
		st.LastRefresh = &t
		if len(st.RegionErrors) == 0 {
			st.RegionErrors = nil
		}
		s.mu.Lock()
		s.status = st
		s.mu.Unlock()
	}()
	c, src, err := s.prov.credentials(ctx, set, now)
	if err != nil {
		st.Error = err.Error()
		slog.Warn("aws: credentials", "err", err)
		return
	}
	st.CredentialSource = src
	if acct, arn, err := callerIdentity(ctx, s.hc, c, s.Endpoint("sts", set.Regions[0]), set.Regions[0], now); err != nil {
		st.Error = fmt.Sprintf("checking credentials: %v", err)
		s.prov.forget()
		return
	} else {
		st.Account, st.Arn = acct, arn
	}
	var matches map[string]string
	if s.Machines != nil {
		matches = s.Machines(ctx)
	}
	for _, region := range set.Regions {
		insts, err := describeInstances(ctx, s.hc, c, s.Endpoint("ec2", region), region, now)
		if err != nil {
			st.RegionErrors[region] = "EC2: " + err.Error()
			continue
		}
		ssm, err := describeSSM(ctx, s.hc, c, s.Endpoint("ssm", region), region, now)
		if err != nil {
			st.RegionErrors[region] = "Session Manager: " + err.Error() // instances still listed
		}
		for i := range insts {
			if info, ok := ssm[insts[i].InstanceID]; ok {
				insts[i].SSMStatus, insts[i].SSMAgentVersion = info.Ping, info.AgentVersion
				insts[i].OSName = info.OS
			}
			if id := matches["id:"+insts[i].InstanceID]; id != "" {
				insts[i].MachineID = id
			} else if ip := insts[i].PrivateIP; ip != "" && matches["ip:"+ip] != "" {
				insts[i].MachineID = matches["ip:"+ip]
			}
		}
		st.Instances = append(st.Instances, insts...)
	}
	sort.Slice(st.Instances, func(i, j int) bool {
		a, b := st.Instances[i], st.Instances[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.InstanceID < b.InstanceID
	})
}

// Policy is the IAM policy the hub needs (shown in the app to copy).
const Policy = `{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "PaddockReadOnlyDiscovery",
    "Effect": "Allow",
    "Action": ["ec2:DescribeInstances", "ssm:DescribeInstanceInformation"],
    "Resource": "*"
  }]
}`

// Package tailnet runs the hub as a node on the user's own tailnet (tsnet),
// so agents and admin Macs anywhere on that tailnet can reach it without
// opening ports (SPEC §4.3). The hub serves the same API, with the same
// pinned TLS key, on its tailnet address. Nothing is registered with any
// account but the user's: the user signs in in the browser (or provides an
// auth key via TS_AUTHKEY).
package tailnet

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/yotelohago/paddock/go/internal/hub/config"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
	"tailscale.com/envknob"
	"tailscale.com/logtail"
	"tailscale.com/tsnet"
)

// Status is what the admin app shows (GET /api/v1/tailscale).
type Status = protocol.TailscaleStatus

// Node manages the hub's tsnet server. Serve is called with each tailnet
// listener (already wrapped in the hub's TLS).
type Node struct {
	Dir      string // state directory (next to the hub DB)
	Hostname string
	Port     string
	TLS      *tls.Config // nil: plain HTTP (behind a proxy)
	Serve    func(net.Listener) error

	mu     sync.Mutex
	srv    *tsnet.Server
	ln     net.Listener
	status Status
}

type persisted struct {
	Enabled bool `json:"enabled"`
}

func (n *Node) prefsPath() string { return filepath.Join(n.Dir, "enabled.json") }

// WantEnabled reports whether the user turned Tailscale on (persisted), or
// PADDOCK_TAILSCALE=on forces it.
func (n *Node) WantEnabled() bool {
	switch strings.ToLower(config.Getenv("PADDOCK_TAILSCALE")) {
	case "on", "1", "true", "yes":
		return true
	case "off", "0", "false", "no":
		return false
	}
	b, err := os.ReadFile(n.prefsPath())
	if err != nil {
		return false
	}
	var p persisted
	return json.Unmarshal(b, &p) == nil && p.Enabled
}

func (n *Node) persist(enabled bool) error {
	if err := os.MkdirAll(n.Dir, 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(persisted{Enabled: enabled})
	return os.WriteFile(n.prefsPath(), b, 0o600)
}

// Start brings the node up (idempotent). It returns once the node is started;
// login happens in the background (Status().LoginURL).
func (n *Node) Start(ctx context.Context) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.srv != nil {
		return nil
	}
	if err := os.MkdirAll(n.Dir, 0o700); err != nil {
		return err
	}
	s := n.newServer()
	if err := s.Start(); err != nil {
		return err
	}
	ln, err := s.Listen("tcp", ":"+n.Port)
	if err != nil {
		s.Close()
		return err
	}
	if n.TLS != nil {
		ln = tls.NewListener(ln, n.TLS)
	}
	n.srv, n.ln = s, ln
	n.status = Status{Enabled: true, State: "starting"}
	go func() {
		if err := n.Serve(ln); err != nil && !errors.Is(err, net.ErrClosed) {
			slog.Debug("tailnet listener closed", "err", err)
		}
	}()
	go n.watch(ctx, s)
	return nil
}

// noLogs turns off Tailscale's log uploads (logtail to log.tailscale.com)
// for the whole process, before any tsnet node starts: Paddock sends
// nothing to anyone but the user's own hub and tailnet. Tailscale calls
// this "no logs, no support"; a tailnet with network flow logs turned on
// refuses such nodes (docs/security/network.md).
func noLogs() {
	envknob.SetNoLogsNoSupport()
	logtail.Disable()
}

// newServer is the hub's tsnet node, with log uploads off.
func (n *Node) newServer() *tsnet.Server {
	noLogs()
	return &tsnet.Server{
		Dir:      n.Dir,
		Hostname: n.Hostname,
		AuthKey:  config.Getenv("TS_AUTHKEY"), // optional; otherwise interactive login
		Logf:     func(string, ...any) {},     // tsnet is chatty; state is reported via Status
		UserLogf: func(format string, args ...any) { slog.Debug("tailscale: " + fmt.Sprintf(format, args...)) },
	}
}

// watch keeps Status current and logs the login URL once.
func (n *Node) watch(ctx context.Context, s *tsnet.Server) {
	lc, err := s.LocalClient()
	if err != nil {
		n.setError(err)
		return
	}
	var lastState, lastURL string
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		st, err := lc.StatusWithoutPeers(ctx)
		n.mu.Lock()
		if n.srv != s { // stopped or restarted
			n.mu.Unlock()
			return
		}
		if err != nil {
			n.status.State, n.status.Error = "error", err.Error()
		} else {
			n.status.Error = ""
			n.status.LoginURL = st.AuthURL
			switch st.BackendState {
			case "Running":
				n.status.State = "running"
			case "NeedsLogin":
				n.status.State = "needsLogin"
			case "NeedsMachineAuth":
				n.status.State = "needsApproval"
			default:
				n.status.State = "starting"
			}
			n.status.IPs = nil
			for _, ip := range st.TailscaleIPs {
				n.status.IPs = append(n.status.IPs, ip.String())
			}
			if st.Self != nil {
				n.status.DNSName = strings.TrimSuffix(st.Self.DNSName, ".")
			}
			if st.CurrentTailnet != nil {
				n.status.Tailnet = st.CurrentTailnet.Name
			}
			n.status.URL = ""
			if n.status.State == "running" && n.status.DNSName != "" {
				scheme := "https"
				if n.TLS == nil {
					scheme = "http"
				}
				n.status.URL = fmt.Sprintf("%s://%s:%s", scheme, n.status.DNSName, n.Port)
			}
		}
		state, url, dns := n.status.State, n.status.LoginURL, n.status.URL
		n.mu.Unlock()
		if state != lastState || url != lastURL {
			logState(state, url, dns)
			lastState, lastURL = state, url
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// logState logs a state change. Never the login URL: whoever opens it
// first adds the hub to their tailnet, so it goes only to admins who manage
// the hub (GET /api/v1/tailscale), not into logs.
func logState(state, loginURL, url string) {
	switch {
	case state == "needsLogin" && loginURL != "":
		slog.Info("tailscale: sign in from the admin app (hub settings, Tailscale) to add the hub to your tailnet, or set TS_AUTHKEY")
	case state == "running":
		slog.Info("tailscale: hub is on your tailnet", "url", url)
	case state == "needsApproval":
		slog.Info("tailscale: approve the hub in your Tailscale admin console")
	}
}

func (n *Node) setError(err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.status.State, n.status.Error = "error", err.Error()
}

// Enable turns Tailscale on and remembers it.
func (n *Node) Enable(ctx context.Context) error {
	if err := n.persist(true); err != nil {
		return err
	}
	return n.Start(ctx)
}

// Disable stops the node; with signOut it also logs out (the hub leaves the
// tailnet and the next Enable asks to sign in again).
func (n *Node) Disable(ctx context.Context, signOut bool) error {
	if err := n.persist(false); err != nil {
		return err
	}
	n.mu.Lock()
	s, ln := n.srv, n.ln
	n.srv, n.ln = nil, nil
	n.status = Status{State: "off"}
	n.mu.Unlock()
	if s == nil {
		return nil
	}
	if signOut {
		if lc, err := s.LocalClient(); err == nil {
			lctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			if err := lc.Logout(lctx); err != nil {
				slog.Warn("tailscale logout", "err", err)
			}
			cancel()
		}
	}
	if ln != nil {
		ln.Close()
	}
	return s.Close()
}

// ServesHubKey reports whether the node presents the hub's own TLS key, so
// that its URL is one of the hub's addresses (SPEC §4.3): it always serves
// the hub's own TLS config, never Tailscale HTTPS certificates (another key,
// which pinned agents would refuse), so this is whether TLS is on. If the
// node ever serves Tailscale's certificates, this must say false for it.
func (n *Node) ServesHubKey() bool { return n.TLS != nil }

// Status returns the current state.
func (n *Node) Status() Status {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.srv == nil {
		return Status{State: "off"}
	}
	st := n.status
	st.IPs = append([]string(nil), st.IPs...)
	return st
}

// Close stops the node without changing the saved preference (hub shutdown).
func (n *Node) Close() {
	n.mu.Lock()
	s, ln := n.srv, n.ln
	n.srv, n.ln = nil, nil
	n.mu.Unlock()
	if ln != nil {
		ln.Close()
	}
	if s != nil {
		s.Close()
	}
}

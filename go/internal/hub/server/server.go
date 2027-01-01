// Package server wires and runs the hub (`paddock hub run`).
package server

import (
	"cmp"
	"context"
	"crypto"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/yotelohago/paddock/go/internal/agent"
	"github.com/yotelohago/paddock/go/internal/hub/alarms"
	"github.com/yotelohago/paddock/go/internal/hub/public"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	"github.com/yotelohago/paddock/go/internal/clock"
	"github.com/yotelohago/paddock/go/internal/hub/agentws"
	"github.com/yotelohago/paddock/go/internal/hub/api"
	"github.com/yotelohago/paddock/go/internal/hub/auth"
	"github.com/yotelohago/paddock/go/internal/hub/aws"
	"github.com/yotelohago/paddock/go/internal/hub/backup"
	"github.com/yotelohago/paddock/go/internal/hub/commands"
	"github.com/yotelohago/paddock/go/internal/hub/config"
	"github.com/yotelohago/paddock/go/internal/hub/discovery"
	"github.com/yotelohago/paddock/go/internal/hub/events"
	"github.com/yotelohago/paddock/go/internal/hub/hubaddr"
	"github.com/yotelohago/paddock/go/internal/hub/live"
	"github.com/yotelohago/paddock/go/internal/hub/loadtest"
	"github.com/yotelohago/paddock/go/internal/hub/mcp"
	"github.com/yotelohago/paddock/go/internal/hub/metrics"
	"github.com/yotelohago/paddock/go/internal/hub/notify"
	"github.com/yotelohago/paddock/go/internal/hub/settings"
	"github.com/yotelohago/paddock/go/internal/hub/status"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/hub/svcstate"
	"github.com/yotelohago/paddock/go/internal/hub/tailnet"
	"github.com/yotelohago/paddock/go/internal/hub/traffic"
	"github.com/yotelohago/paddock/go/internal/hub/views"
	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/tlspin"
	"path/filepath"
)

// statusConfig maps UI-editable hub settings onto the status engine.
func statusConfig(h protocol.HubSettings) status.Config {
	c := status.DefaultConfig()
	c.UnresponsiveAfter = time.Duration(h.UnresponsiveAfterSec) * time.Second
	c.OfflineAfter = time.Duration(h.OfflineAfterSec) * time.Second
	c.DisconnectGrace = time.Duration(h.DisconnectGraceSec) * time.Second
	return c
}

// Run serves the hub until ctx is cancelled.
func Run(ctx context.Context, cfg config.Config) error {
	st, err := store.OpenSQLite(ctx, cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()
	clk := clock.Real{}
	now := clk.Now()

	// Sockets from a previous process are gone.
	if err := st.MarkAllDisconnected(ctx, now); err != nil {
		return err
	}
	sessionID, prevAlive, err := st.StartHubSession(ctx, now)
	if err != nil {
		return err
	}

	dataDir := filepath.Dir(cfg.DBPath)
	hubID, err := settings.HubID(dataDir)
	if err != nil {
		return err
	}
	defaults := protocol.DefaultHubSettings()
	defaults.UnresponsiveAfterSec, defaults.OfflineAfterSec = int(cfg.UnresponsiveAfter.Seconds()), int(cfg.OfflineAfter.Seconds())
	var engine *status.Engine
	// Set below; the tailnet listener may serve a settings change before that.
	var bonjour atomic.Pointer[discovery.Announcer]
	hubSettings, err := settings.Open(dataDir, defaults, func(h protocol.HubSettings) {
		engine.SetConfig(ctx, statusConfig(h))
		if a := bonjour.Load(); a != nil {
			a.SetHubName(h.HubName()) // announced under the new name (SPEC §9)
		}
	})
	if err != nil {
		return err
	}

	bus := events.NewBus()
	dups := &agentws.Duplicates{}
	svcs := &svcstate.Tracker{}
	vl := views.Loader{Store: st, Dups: dups, Now: clk.Now, Services: svcs}
	engine = &status.Engine{Store: st, Clock: clk, Config: statusConfig(hubSettings.Get())}
	if prevAlive != nil {
		slog.Info("hub was offline", "since", prevAlive.Format(time.RFC3339), "for", now.Sub(*prevAlive).Round(time.Second).String())
		if err := engine.HubStarted(ctx, *prevAlive); err != nil {
			return err
		}
	}
	cmds := &commands.Service{Store: st, Clock: clk, Bus: bus, HubID: hubID}
	agents := &agentws.Handler{Store: st, Clock: clk, Engine: engine, Bus: bus, Views: vl, Commands: cmds, Dups: dups, Services: svcs}
	cmds.Deliver = agents.Send
	agents.PublicIP = func() bool { return hubSettings.Get().PublicIPLookup }
	admin := &auth.Tokens{Store: st}
	if tok, ignored := cfg.StaticAdminToken(); tok != "" {
		admin.Static = auth.NewStaticAdmin(tok)
	} else if ignored {
		slog.Warn("PADDOCK_ADMIN_TOKEN is ignored: with PADDOCK_PUBLIC_URL and no public mode (a reverse proxy in front) the hub can't tell internet requests from local ones; pair an admin device instead")
	}
	srv := &api.Server{Store: st, Clock: clk, Admin: admin, Bus: bus, Engine: engine, Agents: agents, Views: vl, Commands: cmds, Settings: hubSettings}
	engine.OnTransition = srv.OnTransition
	if err := srv.SyncRoles(ctx); err != nil { // roles and token scopes from the latest signed key set (SPEC §34.2)
		return fmt.Errorf("admin roles: %w", err)
	}
	alarmSvc := &alarms.Service{Store: st, Views: vl, Clock: clk, Bus: bus}
	srv.Alarms = alarmSvc
	if config.MCPEnabled() { // LLM access (SPEC §20), off by default
		srv.MCP = &mcp.Server{Store: st, Views: vl, Settings: hubSettings, Clock: clk, Bus: bus, Version: agent.Version}
		slog.Info("MCP endpoint on at /mcp (mt_ tokens; read-only tools, command proposals need an admin's signature)")
	}

	go engine.Run(ctx, 5*time.Second)
	go cmds.Run(ctx, 10*time.Second)
	go pruneHistory(ctx, st, hubSettings.Get, clk.Now)
	go func() { // hub liveness, used to find hub-offline windows after a crash
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := st.TouchHubSession(ctx, sessionID, clk.Now()); err != nil && ctx.Err() == nil {
					slog.Error("hub session tick", "err", err)
				}
			}
		}
	}()

	// Request contexts derive from ctx so shutdown also ends hijacked WebSockets,
	// which http.Server.Shutdown does not close.
	// Request bodies have their own deadline (api.Server.BodyReadTimeout);
	// IdleTimeout drops idle keep-alive connections (not WebSockets).
	httpSrv := &http.Server{Addr: cfg.Listen, Handler: srv.Routes(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
		BaseContext: func(net.Listener) context.Context { return ctx }}
	fingerprint := ""
	if cfg.TLS && cfg.TLSCert != "" {
		// A corporate certificate instead of the hub's own key (SPEC C1).
		cf := &tlspin.CertFiles{CertPath: cfg.TLSCert, KeyPath: cfg.TLSKey}
		fp, err := cf.Load()
		if err != nil {
			return err
		}
		fingerprint = fp
		httpSrv.TLSConfig = &tls.Config{GetCertificate: cf.GetCertificate, MinVersion: tls.VersionTLS12}
	} else if cfg.TLS {
		cert, fp, err := tlspin.LoadOrCreate(dataDir)
		if err != nil {
			return err
		}
		fingerprint = fp
		httpSrv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}
	srv.Fingerprint = fingerprint
	srv.Vault = &api.VaultStore{Dir: dataDir}
	// AWS read-only discovery (SPEC §18): off until configured in the app;
	// never in offline mode.
	awsSvc, err := aws.New(dataDir, config.Getenv, cfg.Offline)
	if err != nil {
		return err
	}
	awsSvc.Machines = func(ctx context.Context) map[string]string { return machineAddresses(ctx, st) }
	srv.AWS = awsSvc
	go awsSvc.Run(ctx, 5*time.Minute)
	// Offline alarms know when an instance was stopped on purpose.
	alarmSvc.Cloud = func(machineID string) *alarms.CloudState {
		if st, at, ok := awsSvc.InstanceState(machineID); ok {
			return &alarms.CloudState{State: st, Checked: at}
		}
		return nil
	}
	alarmSvc.CloudRefresh = awsSvc.Kick
	// Alarm notifications (ntfy, Pushover, webhooks, email): off until
	// configured in the app; never in offline mode.
	notifySvc, err := notify.New(dataDir, cfg.Offline)
	if err != nil {
		return err
	}
	notifySvc.HubName, _ = os.Hostname()
	notifySvc.MachineName = func(ctx context.Context, id string) string {
		m, err := st.GetMachine(ctx, id)
		if err != nil {
			return ""
		}
		if m.DisplayName != "" {
			return m.DisplayName
		}
		return m.Hostname
	}
	notifySvc.AllowLocal = func() bool { return hubSettings.Get().NotifyLocalNetwork }
	srv.Notify = notifySvc
	go notifySvc.Run(ctx)
	// Live traffic (SPEC §22): agents stream only while an admin watches.
	trafficMgr := &traffic.Manager{Send: agents.Send, Connected: agents.Connected, Bus: bus, Now: clk.Now}
	srv.Traffic = trafficMgr
	go trafficMgr.Run(ctx)
	// Live mode: fast heartbeats while an app shows a machine's detail.
	liveMgr := &live.Manager{Send: agents.Send, Connected: agents.Connected, Now: clk.Now}
	srv.Live = liveMgr
	go liveMgr.Run(ctx)
	// Load-test recordings (SPEC §23) hold their own watches and keep the samples.
	recorder := &loadtest.Recorder{Store: st, Traffic: trafficMgr, Bus: bus, Now: clk.Now,
		NewID: func() string { return protocol.NewULID(clk.Now()) }}
	agents.OnTraffic = func(id string, s protocol.TrafficSample) {
		if trafficMgr.Sample(id, s) {
			recorder.Sample(id, s)
		}
	}
	srv.LoadTests = recorder
	go recorder.Run(ctx)
	trafficAgg := &traffic.Aggregator{Store: st, Now: clk.Now}
	agents.OnCounters = trafficAgg.Heartbeat
	srv.TrafficHistory = trafficAgg
	metricsRec := &metrics.Recorder{Store: st, Now: clk.Now}
	agents.OnMetrics = metricsRec.Heartbeat
	srv.MetricsHistory = metricsRec
	go metricsRec.Run(ctx)
	go trafficAgg.Run(ctx)
	alarmSvc.Notify = func(kind string, a protocol.Alarm, machineID string, at time.Time) {
		notifySvc.Enqueue(notify.Event{Kind: kind, Alarm: a, MachineID: machineID, At: at})
	}
	go alarmSvc.Run(ctx, 15*time.Second)
	srv.Version = agent.Version
	srv.Backup = func(ctx context.Context, w io.Writer, h backup.Header, passphrase string) error {
		return backup.Write(w, backup.Source{DataDir: dataDir, Header: h,
			Snapshot: func(dest string) error { return st.Snapshot(ctx, dest) }}, passphrase)
	}

	// Tailscale: the hub as a node on the user's own tailnet, same API, same
	// pinned key. Off until the user signs in from the admin app (or
	// PADDOCK_TAILSCALE=on); TS_AUTHKEY skips the browser sign-in.
	_, port, _ := net.SplitHostPort(cfg.Listen)
	tsHost := os.Getenv("PADDOCK_TS_HOSTNAME")
	if tsHost == "" {
		tsHost = "paddock-hub"
	}
	// Its own http.Server and a copy of the TLS config: sharing one config
	// between two listeners lets net/http's HTTP/2 setup on one break the other.
	tsSrv := &http.Server{Handler: httpSrv.Handler, ReadHeaderTimeout: httpSrv.ReadHeaderTimeout, IdleTimeout: httpSrv.IdleTimeout, BaseContext: httpSrv.BaseContext}
	var tsTLS *tls.Config
	if httpSrv.TLSConfig != nil {
		tsTLS = httpSrv.TLSConfig.Clone()
		tsTLS.NextProtos = []string{"http/1.1"} // WebSockets need HTTP/1.1
	}
	// Every address on which the hub presents its own key (SPEC §4.3): sent
	// to agents in welcome and again when it changes, and in GET /api/v1/hub.
	// Public mode only: its certificate is for the hub's own key, unlike
	// PADDOCK_PUBLIC_URL alone (the user's proxy presents its own).
	var tsNode *tailnet.Node
	addrSrc := hubaddr.Source{Listen: cfg.Listen, TLS: cfg.TLS, LANName: discovery.LANName,
		Tailnet: func() *hubaddr.Tailnet {
			if tsNode == nil || !tsNode.ServesHubKey() {
				return nil
			}
			if st := tsNode.Status(); st.State == "running" && st.URL != "" {
				return &hubaddr.Tailnet{URL: st.URL, IPs: st.IPs}
			}
			return nil
		}}
	if cfg.PublicDomain != "" {
		addrSrc.PublicURL = cfg.PublicURL
	}
	addrs := &hubaddr.Tracker{Compute: addrSrc.List, OnChange: func(l []protocol.HubAddress) { agents.PushHubAddresses(l) }}
	agents.HubAddresses, srv.Addresses = addrs.Current, addrs.Current

	if cfg.Offline {
		// No Tailscale node at all: the API reports offline mode and refuses to enable it.
		srv.Offline = true
		slog.Info("offline mode: Tailscale and public mode are off and can't be turned on")
	} else {
		ts := &tailnet.Node{Dir: filepath.Join(dataDir, "tailscale"), Hostname: tsHost, Port: port, TLS: tsTLS, Serve: tsSrv.Serve}
		srv.Tailnet, tsNode = ts, ts
		if ts.WantEnabled() {
			if err := ts.Start(ctx); err != nil {
				slog.Error("tailscale did not start (the hub keeps running without it)", "err", err)
			}
		}
		defer ts.Close()
	}

	// Public mode (SPEC §8.4): a Let's Encrypt certificate for the hub's own
	// key on PADDOCK_PUBLIC_LISTEN (:443), behind per-IP rate limits and with
	// the static admin token refused. Agents and the app keep the same pin.
	if cfg.PublicDomain != "" {
		hubCert := httpSrv.TLSConfig.Certificates[0]
		signer, ok := hubCert.PrivateKey.(crypto.Signer)
		if !ok {
			return errors.New("public mode: hub key cannot sign")
		}
		certs := &public.Certs{Domain: cfg.PublicDomain, Email: cfg.ACMEEmail, DirectoryURL: cfg.ACMEDirectory,
			Dir: filepath.Join(dataDir, "acme"), Key: signer, Fallback: hubCert}
		if err := certs.Load(); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.Warn("public certificate: ignoring the stored one", "err", err)
		}
		pubSrv := &http.Server{Addr: cfg.PublicListen, Handler: public.NewGuard().Wrap(httpSrv.Handler),
			ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10,
			BaseContext: httpSrv.BaseContext, TLSConfig: certs.TLSConfig()}
		ln, err := net.Listen("tcp", cfg.PublicListen)
		if err != nil {
			return fmt.Errorf("public mode: listen on %s: %w (Linux: grant CAP_NET_BIND_SERVICE for port 443)", cfg.PublicListen, err)
		}
		ln = public.LimitConns(ln, public.MaxConnsPerIP)
		go func() {
			if err := pubSrv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				slog.Error("public listener stopped", "err", err)
			}
		}()
		go func() {
			<-ctx.Done()
			sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			pubSrv.Shutdown(sctx)
		}()
		go certs.Run(ctx)
		srv.PublicURL = cfg.PublicURL
		slog.Info("public mode on", "url", cfg.PublicURL, "listen", cfg.PublicListen, "acme", cmp.Or(cfg.ACMEDirectory, "Let's Encrypt"),
			"note", "the static admin token is refused on this address; enrollment needs an admin-created token")
	} else if cfg.PublicURL != "" {
		srv.PublicURL = cfg.PublicURL // e.g. behind the user's own reverse proxy
	}

	// Bonjour/mDNS announcement (hint only; trust comes from the pinned key),
	// under the hub's name when it has one, again when it's renamed.
	if config.BonjourEnabled() {
		host, _ := os.Hostname()
		if svc, ok := discovery.FromListen(cfg.Listen, hubID, fingerprint, host); ok {
			a := discovery.NewAnnouncer(svc, host, hubSettings.Get().HubName())
			bonjour.Store(a)
			// A rename between reading the name and Store is picked up here.
			a.SetHubName(hubSettings.Get().HubName())
			go a.Run(ctx)
		}
	}
	go addrs.Run(ctx, time.Minute)
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		httpSrv.Shutdown(sctx)
	}()
	hs := hubSettings.Get()
	slog.Info("paddock hub listening", "addr", cfg.Listen, "tls", cfg.TLS, "fingerprint", fingerprint, "db", cfg.DBPath, "hubId", hubID,
		"unresponsiveAfterSec", hs.UnresponsiveAfterSec, "offlineAfterSec", hs.OfflineAfterSec, "staticAdminToken", admin.Static != nil)
	if keys := cmds.ApprovedKeys(ctx); len(keys) == 0 {
		slog.Info("no admin Mac is paired yet: run `paddock hub pairing-code` and pair from the admin app")
	}
	if cfg.TLS {
		err = httpSrv.ListenAndServeTLS("", "")
	} else {
		err = httpSrv.ListenAndServe()
	}
	agents.Wait(10 * time.Second)
	if stopErr := st.StopHubSession(context.Background(), sessionID, clk.Now()); stopErr != nil {
		slog.Error("hub session stop", "err", stopErr)
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// pruneHistory applies the command and audit retention settings (0 = keep)
// shortly after start and then every hour.
func pruneHistory(ctx context.Context, st store.Store, get func() protocol.HubSettings, now func() time.Time) {
	t := time.NewTimer(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		h := get()
		// Pairing codes last 15 minutes: a day after expiry nothing needs them.
		if _, err := st.PrunePairingCodes(ctx, now().Add(-24*time.Hour)); err != nil {
			slog.Error("prune pairing codes", "err", err)
		}
		if d := h.CommandRetentionDays; d > 0 {
			if n, err := st.PruneCommands(ctx, now().AddDate(0, 0, -d)); err != nil {
				slog.Error("prune command history", "err", err)
			} else if n > 0 {
				slog.Info("pruned command history", "commands", n, "olderThanDays", d)
			}
		}
		if d := h.AuditRetentionDays; d > 0 {
			if n, err := st.PruneAudit(ctx, now().AddDate(0, 0, -d)); err != nil {
				slog.Error("prune audit log", "err", err)
			} else if n > 0 {
				slog.Info("pruned audit log", "entries", n, "olderThanDays", d)
			}
		}
		t.Reset(time.Hour)
	}
}

// machineAddresses maps each enrolled machine's cloud instance id ("id:…")
// and private IPv4 addresses ("ip:…") to its id, to match AWS instances.
func machineAddresses(ctx context.Context, st store.Store) map[string]string {
	out := map[string]string{}
	ms, err := st.ListMachines(ctx)
	if err != nil {
		return out
	}
	for _, m := range ms {
		raw, err := st.GetInventory(ctx, m.ID)
		if err != nil || raw == nil {
			continue
		}
		var inv protocol.Inventory
		if json.Unmarshal(raw, &inv) != nil {
			continue
		}
		if v := inv.Virtualization; v != nil && v.InstanceID != nil {
			out["id:"+*v.InstanceID] = m.ID
		}
		for _, i := range inv.Interfaces {
			if i.IsTailscale {
				continue
			}
			for _, a := range i.IPv4 {
				if _, taken := out["ip:"+a]; !taken {
					out["ip:"+a] = m.ID
				}
			}
		}
	}
	return out
}

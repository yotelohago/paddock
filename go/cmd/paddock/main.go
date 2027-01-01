// Command paddock is the single Paddock binary: `paddock hub …` and `paddock agent …`.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/yotelohago/paddock/go/internal/agent"
	"github.com/yotelohago/paddock/go/internal/containers"
	"github.com/yotelohago/paddock/go/internal/hub/auth"
	"github.com/yotelohago/paddock/go/internal/hub/config"
	"github.com/yotelohago/paddock/go/internal/hub/server"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/tlspin"
)

const usage = `usage:
  paddock hub run                       run the hub (config from PADDOCK_* env vars)
  paddock hub pairing-code [--role R]   print a one-time code to pair an admin device (valid 15 min);
                                        R (owner, admin, operator, viewer, vaultReader, none) is a hint for its approver
  paddock hub fingerprint [--raw]       print the hub's TLS key fingerprint (pin it on agents)
  paddock hub healthcheck               exit 0 if the hub on this machine is ready (container HEALTHCHECK)
  paddock hub enroll-token [--uses N] [--hours H]   print an enrollment token and the agent's enroll flags
  paddock hub backup [--out FILE]       write an encrypted backup (database, hub key, settings)
  paddock hub restore [--force] FILE    restore a backup into the data directory (hub stopped)
  paddock hub admins [reset --approve ID]   list admin Macs; recovery: make ID the only approved one
  paddock agent run [--dir D]           run the agent
  paddock agent enroll --hub URL --token-file F|--token T [--hub-fingerprint FP | --hub-ca system|FILE] [--admin-keys ID,ID] [--proxy URL] [--dir D]
  paddock agent proxy [URL | --clear] [--dir D]   show or set how the agent reaches its hub (http:// or socks5://host:port)
  paddock agent status [--dir D]        show config, enrollment, the hub's addresses and buffer state
  paddock agent collect [--json]        collect and print inventory
  paddock agent trust reset --admin-keys ID   recovery: trust only these admin keys (from this machine's hub)
  paddock agent service install|uninstall|start|stop|status   (Windows, macOS) install and manage the agent service
      macOS: install [--hub URL --token-file F …] also enrolls; uninstall [--forget] also drops the enrollment
  paddock mcp --hub URL [--hub-fingerprint FP | --hub-ca system|FILE] [--token-file F]
                                        stdio MCP bridge to the hub's /mcp for LLM clients (token: mt_…)
  paddock aws credentials --profile P   AWS CLI credential_process for profiles the Paddock app manages (macOS)
  paddock version

--dir keeps config and state under D (development, unprivileged).
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if os.Args[1]+" "+arg(2) == "agent run" && runningAsService() {
		runService()
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] + " " + arg(2) {
	case "hub run":
		err = hubRun(ctx)
	case "hub pairing-code":
		err = hubPairingCode(ctx, os.Args[3:])
	case "hub fingerprint":
		err = hubFingerprint(os.Args[3:])
	case "hub healthcheck":
		err = hubHealthcheck(ctx)
	case "hub backup":
		err = hubBackup(ctx, os.Args[3:])
	case "hub restore":
		err = hubRestore(os.Args[3:])
	case "hub enroll-token":
		err = hubEnrollToken(ctx, os.Args[3:])
	case "hub admins":
		err = hubAdmins(ctx, os.Args[3:])
	case "agent trust":
		err = agentTrust(ctx, os.Args[3:])
	case "agent run":
		err = agentRun(ctx, os.Args[3:])
	case "agent enroll":
		err = agentEnroll(ctx, os.Args[3:])
	case "agent proxy":
		err = agentProxy(os.Args[3:])
	case "agent status":
		err = agentStatus(os.Args[3:])
	case "agent collect":
		err = agentCollect(ctx, os.Args[3:])
	case "agent service":
		err = agentService(os.Args[3:])
	case "aws credentials":
		err = awsCredentials(ctx, os.Args[3:])
	default:
		if os.Args[1] == "mcp" {
			err = mcpBridge(ctx, os.Args[2:])
			break
		}
		if os.Args[1] == "version" {
			if agent.ReadOnly {
				fmt.Println("paddock", agent.Version, "(read-only agent: no command runner)")
			} else {
				fmt.Println("paddock", agent.Version)
			}
			return
		}
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		slog.Error(err.Error())
		os.Exit(1)
	}
}

func arg(i int) string {
	if len(os.Args) > i {
		return os.Args[i]
	}
	return ""
}

func setupLog(json bool, level string) *slog.Logger { return setupLogTo(os.Stderr, json, level) }

func setupLogTo(w io.Writer, json bool, level string) *slog.Logger {
	var lv slog.Level
	_ = lv.UnmarshalText([]byte(level))
	var h slog.Handler = slog.NewTextHandler(w, &slog.HandlerOptions{Level: lv})
	if json {
		h = slog.NewJSONHandler(w, &slog.HandlerOptions{Level: lv})
	}
	l := slog.New(h)
	slog.SetDefault(l)
	return l
}

func hubRun(ctx context.Context) error {
	// Settings in <data dir>/hub.env override the environment: the Mac app's
	// "This Mac" hub is a LaunchAgent whose plist can't change, so the app
	// writes its choices (e.g. listen on the LAN) there.
	if err := loadHubEnv(filepath.Join(filepath.Dir(hubDBPath()), "hub.env")); err != nil {
		return err
	}
	cfg, err := config.FromEnv()
	var out io.Writer = os.Stderr
	if p := os.Getenv("PADDOCK_LOG_FILE"); p != "" {
		w, lerr := newRotatingLog(config.ExpandHome(p), 10<<20)
		if lerr != nil {
			return lerr
		}
		defer w.Close()
		out = w
	}
	setupLogTo(out, true, cfg.LogLevel)
	if err != nil {
		return err
	}
	return server.Run(ctx, cfg)
}

// loadHubEnv applies PADDOCK_* settings from a KEY=VALUE file (missing file: nothing to do).
func loadHubEnv(path string) error {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for i, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		if !ok || !strings.HasPrefix(k, "PADDOCK_") || k == "PADDOCK_DB_PATH" {
			return fmt.Errorf("%s:%d: expected PADDOCK_NAME=value", path, i+1)
		}
		os.Setenv(k, strings.Trim(strings.TrimSpace(v), `"'`))
	}
	return nil
}

func hubPairingCode(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("hub pairing-code", flag.ContinueOnError)
	role := fs.String("role", "", "role hint shown on the paired device and preselected when approving it (never a grant)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *role != "" && !protocol.KnownRole(*role) {
		return fmt.Errorf("unknown role %q (one of %s)", *role, strings.Join(protocol.Roles, ", "))
	}
	dbPath := hubDBPath()
	st, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	fp := ""
	if config.TLSEnabled() {
		if fp, err = hubKeyFingerprint(dbPath); err != nil {
			return err
		}
	}
	code, rec := auth.NewPairingCode(fp)
	rec.CreatedAt = time.Now().UTC()
	if err := st.CreatePairingCode(ctx, rec, rec.CreatedAt.Add(15*time.Minute), *role); err != nil {
		return err
	}
	fmt.Printf("Pairing code: %s\nValid for 15 minutes, one use. In the admin app click + (Add Hub) in the hub rail and enter it.\n", code)
	if *role != "" {
		fmt.Printf("Role hint: %s (an approver still picks the role).\n", *role)
	}
	return nil
}

// hubEnrollToken creates an enrollment token from the hub's own machine
// (headless hubs, scripts), like the admin app's Add Machine.
func hubEnrollToken(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("hub enroll-token", flag.ContinueOnError)
	uses := fs.Int("uses", 1, "how many machines may enroll with it")
	hours := fs.Int("hours", 2, "hours until it expires")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *uses < 1 || *hours < 1 {
		return errors.New("--uses and --hours must be at least 1")
	}
	dbPath := hubDBPath()
	st, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	now := time.Now().UTC()
	tok, rec := auth.NewToken(auth.PrefixEnrollment)
	rec.CreatedAt = now
	if err := st.CreateEnrollmentToken(ctx, store.EnrollmentToken{TokenRecord: rec, UsesRemaining: *uses, ExpiresAt: now.Add(time.Duration(*hours) * time.Hour)}); err != nil {
		return err
	}
	flags := "--token " + tok
	if config.TLSEnabled() {
		if fp, err := hubKeyFingerprint(dbPath); err == nil {
			flags += " --hub-fingerprint " + fp
		}
	}
	var keys []string
	if ks, err := st.ListAdminKeys(ctx); err == nil {
		for _, k := range ks {
			if k.Approved && k.RevokedAt == nil {
				keys = append(keys, k.KeyID)
			}
		}
	}
	if len(keys) > 0 {
		flags += " --admin-keys " + strings.Join(keys, ",")
	}
	fmt.Printf("Enrollment token (%d use(s), expires in %d h):\n  %s\nOn the machine: sudo paddock agent enroll --hub https://<this hub's address> %s\n", *uses, *hours, tok, flags)
	return nil
}

func hubFingerprint(args []string) error {
	raw := len(args) > 0 && args[0] == "--raw"
	dbPath := hubDBPath()
	fp, err := hubKeyFingerprint(dbPath)
	if err != nil {
		return err
	}
	if raw {
		fmt.Println(fp)
	} else {
		fmt.Printf("Hub key fingerprint: %s\n  (%s …)\n", fp, tlspin.Grouped(fp))
	}
	return nil
}

func agentFlags(name string, args []string, extra func(*flag.FlagSet)) (agent.Paths, error) {
	fs := flag.NewFlagSet("agent "+name, flag.ContinueOnError)
	dir := fs.String("dir", os.Getenv("PADDOCK_AGENT_DIR"), "config/state directory (default: system location)")
	if extra != nil {
		extra(fs)
	}
	if err := fs.Parse(args); err != nil {
		return agent.Paths{}, err
	}
	return agent.DefaultPaths(*dir), nil
}

func agentRun(ctx context.Context, args []string) error {
	paths, err := agentFlags("run", args, nil)
	if err != nil {
		return err
	}
	log := setupLog(false, os.Getenv("PADDOCK_LOG_LEVEL"))
	if err := agent.SecureDataDir(paths); err != nil {
		return fmt.Errorf("secure data directory: %w", err)
	}
	cfg, err := agent.LoadConfig(paths.ConfigFile)
	if err != nil {
		return err
	}
	a, err := agent.New(cfg, paths, platform.New(), log)
	if err != nil {
		return err
	}
	return a.Run(ctx)
}

// hubKeyFingerprint is the fingerprint agents and admin apps pin: of the
// corporate certificate when PADDOCK_TLS_CERT is set, else of the hub's own
// key (created on first use).
func hubKeyFingerprint(dbPath string) (string, error) {
	if c := config.Getenv("PADDOCK_TLS_CERT"); c != "" {
		return tlspin.CertFileFingerprint(c)
	}
	_, fp, err := tlspin.LoadOrCreate(filepath.Dir(dbPath))
	return fp, err
}

// applyHubTrust sets how the agent trusts the hub: a pinned key fingerprint,
// or a certificate authority (--hub-ca system, or a PEM file that is copied
// next to the agent's state so it can't go missing or be swapped).
func applyHubTrust(cfg *agent.Config, paths agent.Paths, hub, fp, ca string) error {
	if err := agent.CheckHubURL(hub); err != nil {
		return fmt.Errorf("--hub: %w", err)
	}
	if fp != "" && ca != "" {
		return errors.New("use --hub-fingerprint (pin the hub's key) or --hub-ca (trust a certificate authority), not both")
	}
	cfg.HubCertFingerprint, cfg.HubCA = tlspin.Normalize(fp), ""
	switch ca {
	case "":
		if strings.HasPrefix(hub, "https://") && cfg.HubCertFingerprint == "" {
			fmt.Fprintln(os.Stderr, "note: no --hub-fingerprint or --hub-ca; the hub must have a publicly trusted certificate")
		}
	case "system":
		cfg.HubCA = "system"
	default:
		b, err := os.ReadFile(ca)
		if err != nil {
			return fmt.Errorf("--hub-ca: %w", err)
		}
		dst := filepath.Join(paths.StateDir, "hub-ca.pem")
		if err := os.MkdirAll(paths.StateDir, 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(dst, b, 0o600); err != nil {
			return err
		}
		if _, err := tlspin.CAConfig(dst); err != nil {
			os.Remove(dst)
			return fmt.Errorf("--hub-ca: %w", err)
		}
		cfg.HubCA = dst
	}
	return nil
}

// enrollArgs are `paddock agent enroll`'s flags. The MSI's EnrollAgent
// action passes every one of them, empty when its property isn't set
// (packaging/windows/paddock.wxs; msi_test.go checks the two agree).
type enrollArgs struct {
	hub, token, tokenFile, keys, hubFP, hubCA, proxy string
}

func (e *enrollArgs) flags(fs *flag.FlagSet) {
	fs.StringVar(&e.proxy, "proxy", "", "reach the hub and releases through this proxy (http://host:port or socks5://host:port), e.g. Tailscale's userspace proxy in a container; saved in agent.json")
	fs.StringVar(&e.hub, "hub", "", "hub URL, e.g. https://mini-01.local:8080 (http:// only for a hub on this machine)")
	tokenFlags(fs, &e.token, &e.tokenFile)
	fs.StringVar(&e.keys, "admin-keys", "", "comma-separated admin key ids to trust (from the admin app); empty = trust the hub's current keys")
	fs.StringVar(&e.hubFP, "hub-fingerprint", "", "hub TLS key fingerprint to pin (from the admin app or `paddock hub fingerprint`)")
	fs.StringVar(&e.hubCA, "hub-ca", "", "trust the hub by certificate authority instead: system (the OS store) or a PEM file (corporate certificate, or TLS ended at a load balancer)")
}

func agentEnroll(ctx context.Context, args []string) error {
	var e enrollArgs
	paths, err := agentFlags("enroll", args, e.flags)
	if err != nil {
		return err
	}
	hub, keys, hubFP, hubCA, proxy := e.hub, e.keys, e.hubFP, e.hubCA, e.proxy
	setupLog(false, "info")
	token, err := enrollToken(e.token, e.tokenFile)
	if err != nil {
		return err
	}
	if hub == "" || token == "" {
		return fmt.Errorf("--hub and a token (--token-file, %s or --token) are required", enrollTokenEnv)
	}
	if err := agent.SecureDataDir(paths); err != nil {
		return fmt.Errorf("secure data directory: %w", err)
	}
	cfg, err := agent.LoadConfig(paths.ConfigFile)
	if err != nil {
		return err
	}
	if err := applyHubTrust(&cfg, paths, hub, hubFP, hubCA); err != nil {
		return err
	}
	if proxy != "" {
		if _, err := agent.ParseProxy(proxy); err != nil {
			return fmt.Errorf("--proxy: %w", err)
		}
		cfg.Proxy = proxy
	}
	var fps []string
	for _, k := range strings.Split(keys, ",") {
		if k = strings.TrimSpace(k); k != "" {
			fps = append(fps, k)
		}
	}
	if len(fps) == 0 {
		fmt.Fprintln(os.Stderr, "warning: no --admin-keys given; trusting whatever admin keys the hub reports now (trust on first use)")
	}
	creds, err := agent.Enroll(ctx, paths, cfg, hub, token, fps, platform.New())
	if err != nil {
		return err
	}
	fmt.Printf("enrolled as %s; config: %s\n", creds.AgentID, paths.ConfigFile)
	return nil
}

// agentProxy shows or sets the proxy the agent reaches its hub and release
// downloads through. A running agent picks it up when it restarts.
func agentProxy(args []string) error {
	fs := flag.NewFlagSet("agent proxy", flag.ContinueOnError)
	dir := fs.String("dir", os.Getenv("PADDOCK_AGENT_DIR"), "config/state directory (default: system location)")
	clear := fs.Bool("clear", false, "remove the proxy (use HTTPS_PROXY from the environment, if set)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	paths := agent.DefaultPaths(*dir)
	cfg, err := agent.LoadConfig(paths.ConfigFile)
	if err != nil {
		return err
	}
	switch {
	case *clear && fs.NArg() > 0:
		return errors.New("give a proxy URL or --clear, not both")
	case *clear:
		cfg.Proxy = ""
	case fs.NArg() == 1:
		if _, err := agent.ParseProxy(fs.Arg(0)); err != nil {
			return err
		}
		cfg.Proxy = fs.Arg(0)
	case fs.NArg() == 0:
		if cfg.Proxy == "" {
			fmt.Println("no proxy (HTTPS_PROXY from the environment is used if set)")
		} else {
			fmt.Println(agent.RedactProxy(cfg.Proxy))
		}
		return nil
	default:
		return errors.New("usage: paddock agent proxy [URL | --clear]")
	}
	if err := agent.SaveConfig(paths.ConfigFile, cfg); err != nil {
		return err
	}
	fmt.Println("saved; restart the agent to apply")
	return nil
}

func agentStatus(args []string) error {
	paths, err := agentFlags("status", args, nil)
	if err != nil {
		return err
	}
	cfg, err := agent.LoadConfig(paths.ConfigFile)
	if err != nil {
		return err
	}
	out := map[string]any{"version": agent.Version, "configFile": paths.ConfigFile, "stateDir": paths.StateDir, "config": cfg}
	if c, err := agent.LoadCredentials(paths); err == nil {
		out["enrolled"], out["agentId"] = true, c.AgentID // never print the token
	} else {
		out["enrolled"], out["enrollError"] = false, err.Error()
	}
	if t, err := agent.LoadTrust(paths); err == nil {
		ids := []string{}
		for _, k := range t.AdminKeys {
			ids = append(ids, k.KeyID+" ("+k.DeviceName+")")
		}
		out["hubId"], out["trustedAdminKeys"] = t.HubID, ids
	}
	// Where the agent looks for its hub: the enrolled address and the ones
	// the hub announced, and the one that last connected (SPEC §4.3).
	out["hubAddresses"] = agent.DescribeHubAddresses(paths, cfg)
	if b, err := agent.OpenBuffer(paths.StateDir, 24*3600e9, 10<<20); err == nil {
		n, size := b.Stats()
		out["epoch"], out["lastSeq"], out["pendingRecords"], out["pendingBytes"] = b.Epoch(), b.LastSeq(), n, size
		b.Close()
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func agentCollect(ctx context.Context, args []string) error {
	var asJSON bool
	paths, err := agentFlags("collect", args, func(fs *flag.FlagSet) { fs.BoolVar(&asJSON, "json", true, "print JSON") })
	if err != nil {
		return err
	}
	cfg, _ := agent.LoadConfig(paths.ConfigFile)
	p := platform.New()
	collectors := append(p.Collectors(platform.Options{LimaUser: cfg.LimaUser, BrewUser: cfg.BrewUser}), agent.ContainerCollector(containers.NewManager(nil)))
	inv := agent.CollectInventory(ctx, collectors)
	sample, _ := p.Sample(ctx)
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{"inventory": inv, "heartbeat": sample, "thermal": platform.ReadThermal()})
}

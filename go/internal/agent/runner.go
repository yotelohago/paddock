//go:build !readonly

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

const (
	maxConcurrent = 4
	chunkSize     = 32 << 10
	killGrace     = 10 * time.Second
)

// MaxOutputPerStream is the output kept/streamed per stream (SPEC §6); variable for tests.
var MaxOutputPerStream = 1 << 20

func defaultHooks() Hooks {
	return Hooks{
		PowerAction: func(ctx context.Context, action string) error {
			argv := powerArgv(action)
			_, err := platform.Run(ctx, "", argv[0], argv[1:]...)
			return err
		},
		Restart: restartSelf,
	}
}

type job struct {
	kind      string          // the command's kind and args, for cancels: a cancel needs
	args      json.RawMessage // the right to run it (SPEC §34.2, §34.4)
	cancel    context.CancelFunc
	cancelled bool
	mu        sync.Mutex
}

// runner executes verified commands with bounded concurrency.
type runner struct {
	a       *Agent
	sem     chan struct{}
	mu      sync.Mutex
	running map[string]*job
}

func newRunner(a *Agent) *runner {
	return &runner{a: a, sem: make(chan struct{}, maxConcurrent), running: map[string]*job{}}
}

// cmdResult is a finished command, before being sent.
type cmdResult struct {
	exit                     *int64
	status, err              string
	stdoutTrunc, stderrTrunc bool
	afterSend                func() // e.g. reboot after the result is reported
}

func ok() cmdResult { var z int64; return cmdResult{exit: &z, status: protocol.CmdSucceeded} }
func failed(format string, a ...any) cmdResult {
	return cmdResult{status: protocol.CmdFailed, err: fmt.Sprintf(format, a...)}
}

// start queues a verified command (extra commands wait for a slot).
func (r *runner) start(ctx context.Context, v verified) {
	jctx, cancel := context.WithCancel(ctx)
	j := &job{cancel: cancel, kind: v.Batch.Kind, args: v.Batch.Args}
	r.mu.Lock()
	r.running[v.CommandID] = j
	r.mu.Unlock()
	go func() {
		defer func() {
			cancel()
			r.mu.Lock()
			delete(r.running, v.CommandID)
			r.mu.Unlock()
			r.a.takeTail(v.CommandID) // every command's, not only those that read it
		}()
		select {
		case r.sem <- struct{}{}:
		case <-jctx.Done():
			r.report(v, time.Now(), cmdResult{status: protocol.CmdCancelled, err: "cancelled while queued"})
			return
		}
		defer func() { <-r.sem }()
		started := time.Now()
		r.a.sendCmd(protocol.TypeCommandAccepted, protocol.CommandAccepted{CommandID: v.CommandID, StartedAt: started.UTC()})
		res := r.exec(jctx, v)
		j.mu.Lock()
		if j.cancelled && res.status != protocol.CmdSucceeded {
			res.status = protocol.CmdCancelled
		}
		j.mu.Unlock()
		r.report(v, started, res)
	}()
}

func (r *runner) report(v verified, started time.Time, res cmdResult) {
	out := protocol.CommandResult{CommandID: v.CommandID, ExitCode: res.exit, DurationMs: time.Since(started).Milliseconds(),
		Status: res.status, StdoutTruncated: res.stdoutTrunc, StderrTruncated: res.stderrTrunc}
	if res.err != "" {
		out.Error = &res.err
	}
	r.a.sendCmd(protocol.TypeCommandResult, out)
	r.a.Log.Info("command finished", "command", v.CommandID, "kind", v.Batch.Kind, "status", res.status, "durationMs", out.DurationMs)
	if res.afterSend != nil {
		go res.afterSend()
	}
}

// cancel stops a running or queued command if allowed(its kind, args) says
// the canceller may run it (nil error). found: there was such a command;
// permitted: the canceller may.
func (r *runner) cancel(id string, allowed func(kind string, args json.RawMessage) error) (found, permitted bool) {
	r.mu.Lock()
	j := r.running[id]
	r.mu.Unlock()
	if j == nil {
		return false, true
	}
	if allowed(j.kind, j.args) != nil {
		return true, false
	}
	j.mu.Lock()
	j.cancelled = true
	j.mu.Unlock()
	j.cancel()
	return true, true
}

// ---- dispatch ----

var vmName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func (r *runner) exec(ctx context.Context, v verified) cmdResult {
	p := v.Batch
	timeout := time.Duration(p.TimeoutSec) * time.Second
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// Every kind's args are read strictly (protocol.DecodeArgs): each key
	// exactly as named, once, and known, so the agent acts on exactly what
	// the admin's app showed and signed.
	decode := func(v any) error { return protocol.DecodeArgs(p.Args, v) }
	a := r.a
	switch p.Kind {
	case protocol.KindShell:
		var o struct {
			Script string `json:"script"`
			Shell  string `json:"shell"`
		}
		if err := decode(&o); err != nil {
			return failed("%v", err)
		}
		if o.Script == "" {
			return failed("args.script is required")
		}
		return r.runScript(ctx, v, o.Script, o.Shell)

	case protocol.KindRefreshInventory:
		if err := decode(&struct{}{}); err != nil {
			return failed("%v", err)
		}
		signal(a.invReq)
		return ok()

	case protocol.KindCheckUpdates:
		if err := decode(&struct{}{}); err != nil {
			return failed("%v", err)
		}
		if runtime.GOOS == "linux" {
			if _, err := platform.LookPath("apt-get"); err == nil {
				if res := r.runArgv(ctx, v, "", []string{"apt-get", "update"}); res.status != protocol.CmdSucceeded {
					return res
				}
			} else if _, err := platform.LookPath("dnf"); err == nil {
				if res := r.runArgv(ctx, v, "", []string{"dnf", "-q", "makecache"}); res.status != protocol.CmdSucceeded {
					return res
				}
			} else if _, err := platform.LookPath("apk"); err == nil {
				if res := r.runArgv(ctx, v, "", []string{"apk", "update"}); res.status != protocol.CmdSucceeded {
					return res
				}
			} else if _, err := platform.LookPath("pacman"); err == nil {
				if res := r.runArgv(ctx, v, "", []string{"pacman", "-Sy", "--noconfirm"}); res.status != protocol.CmdSucceeded {
					return res
				}
			} else if _, err := platform.LookPath("zypper"); err == nil {
				if res := r.runArgv(ctx, v, "", []string{"zypper", "--non-interactive", "refresh"}); res.status != protocol.CmdSucceeded {
					return res
				}
			}
		}
		a.invalidateUpdates()
		signal(a.invReq)
		return ok()

	case protocol.KindInstallUpdates:
		var o struct {
			Labels  []string `json:"labels"`
			All     bool     `json:"all"`
			Restart bool     `json:"restart"`
		}
		if err := decode(&o); err != nil {
			return failed("%v", err)
		}
		if !o.All && len(o.Labels) == 0 {
			return failed("args.labels or args.all is required")
		}
		if err := checkUpdateLabels(runtime.GOOS, o.Labels); err != nil {
			return failed("%v", err)
		}
		if runtime.GOOS == "windows" {
			res := r.installWindowsUpdates(ctx, v, o.Labels, o.All)
			a.invalidateUpdates()
			signal(a.invReq)
			if res.status == protocol.CmdSucceeded && o.Restart {
				res.afterSend = func() { r.power("reboot", 5*time.Second) }
			}
			return res
		}
		argv, env := installArgv(runtime.GOOS, hasTool, o.Labels, o.All, o.Restart)
		if argv == nil {
			return failed("no supported package manager")
		}
		res := r.runArgvEnv(ctx, v, "", argv, env)
		if runtime.GOOS == "darwin" && res.status != protocol.CmdSucceeded && strings.Contains(strings.ToLower(res.err+a.takeTail(v.CommandID)), "authenticat") {
			res.err = "needsCredentials: this update requires the owner's password on Apple Silicon (MDM/DDM will handle this later)"
		}
		a.invalidateUpdates()
		signal(a.invReq)
		if res.status == protocol.CmdSucceeded && o.Restart && runtime.GOOS == "linux" {
			res.afterSend = func() { r.power("reboot", 5*time.Second) }
		}
		return res

	case protocol.KindReboot, protocol.KindShutdown:
		var o struct {
			DelaySec *int `json:"delaySec"`
		}
		if err := decode(&o); err != nil {
			return failed("%v", err)
		}
		delay := 60
		if o.DelaySec != nil {
			delay = *o.DelaySec
		}
		if delay < 0 || delay > 3600 {
			return failed("delaySec must be 0–3600")
		}
		action := "reboot"
		if p.Kind == protocol.KindShutdown {
			action = "shutdown"
		}
		res := ok()
		res.afterSend = func() { r.power(action, time.Duration(delay)*time.Second) }
		r.output(v.CommandID, "stdout", 0, fmt.Sprintf("%s scheduled in %d s\n", action, delay))
		return res

	case protocol.KindLockScreen:
		if err := decode(&struct{}{}); err != nil {
			return failed("%v", err)
		}
		if runtime.GOOS == "windows" {
			return failed("lockScreen is not supported on Windows yet")
		}
		if runtime.GOOS == "darwin" {
			return r.runArgv(ctx, v, "", []string{"pmset", "displaysleepnow"})
		}
		return r.runArgv(ctx, v, "", []string{"loginctl", "lock-sessions"})

	case protocol.KindInstallSSHKey:
		var o struct {
			User      string `json:"user"`
			PublicKey string `json:"publicKey"`
		}
		if err := decode(&o); err != nil {
			return failed("%v", err)
		}
		added, path, err := installAuthorizedKey(o.User, o.PublicKey)
		if err != nil {
			return failed("%v", err)
		}
		msg := "key already in " + path + "\n"
		if added {
			msg = "added the key to " + path + "\n"
		}
		r.output(v.CommandID, "stdout", 0, msg)
		return ok()

	case protocol.KindLimaCtl:
		// The action the command was classified by (protocol.CommandAction),
		// never a second reading of args that could disagree with it.
		action, okAction := protocol.CommandAction(p.Args)
		if !okAction {
			return failed("args.action must be given once, as \"action\"")
		}
		var o struct {
			Action string `json:"action"`
			VM     string `json:"vm"`
		}
		if err := decode(&o); err != nil {
			return failed("%v", err)
		}
		vm := o.VM
		if !vmName.MatchString(vm) {
			return failed("args.vm must be a Lima instance name")
		}
		u := a.Config.LimaUser
		if u == "" {
			if s, _ := a.Platform.Sample(ctx); s.ConsoleUser != nil {
				u = *s.ConsoleUser
			}
		}
		if u == "" {
			// limactl is a user's tool (Homebrew): it never runs as root.
			return failed("no limaUser configured and nobody is logged in: limactl runs as the user who owns the VMs")
		}
		switch action {
		case "start", "stop":
			return r.runArgv(ctx, v, u, []string{"limactl", action, vm})
		case "restart":
			if res := r.runArgv(ctx, v, u, []string{"limactl", "stop", vm}); res.status != protocol.CmdSucceeded {
				return res
			}
			return r.runArgv(ctx, v, u, []string{"limactl", "start", vm})
		}
		return failed("args.action must be start, stop or restart")

	case protocol.KindKillProcess:
		var o killArgs
		if err := decode(&o); err != nil {
			return failed("%v", err)
		}
		seq := int64(0)
		say := func(s string) { r.output(v.CommandID, "stdout", seq, s); seq++ }
		if err := killProcess(ctx, o, 5*time.Second, say); err != nil {
			return failed("%v", err)
		}
		return ok()

	case protocol.KindContainer:
		return r.container(ctx, v)

	case protocol.KindSetConfig:
		var o struct {
			Patch json.RawMessage `json:"patch"`
		}
		if err := decode(&o); err != nil {
			return failed("%v", err)
		}
		if o.Patch == nil {
			return failed("args.patch is required")
		}
		return r.applyConfig(v, o.Patch)

	case protocol.KindResetConfig:
		if err := decode(&struct{}{}); err != nil {
			return failed("%v", err)
		}
		return r.applyConfig(v, nil)

	case protocol.KindUpdateAgent:
		return r.updateAgent(ctx, v)

	case protocol.KindWakeOnLan:
		return r.wakeOnLan(v, p.Args)

	case protocol.KindNoSleep:
		args, err := protocol.ParseNoSleepArgs(p.Args, time.Now())
		if err != nil {
			return failed("%v", err)
		}
		if err := r.a.noSleep.set(ctx, args); err != nil {
			return failed("%v", err)
		}
		signal(r.a.hbNow) // the apps see it now, not at the next heartbeat
		st := r.a.noSleep.status(ctx, false)
		switch {
		case !args.Enabled:
			r.output(v.CommandID, "stdout", 0, "No Sleep is off: the machine sleeps as its settings say\n")
		case args.Until != nil:
			r.output(v.CommandID, "stdout", 0, "No Sleep is on until "+args.Until.Format(time.RFC3339)+"\n")
		default:
			r.output(v.CommandID, "stdout", 0, "No Sleep is on until turned off\n")
		}
		if st.Error != "" {
			r.output(v.CommandID, "stderr", 1, "partly: "+st.Error+"\n")
		}
		return ok()

	case protocol.KindPowerSettings:
		args, err := protocol.ParsePowerSettingsArgs(p.Args)
		if err != nil {
			return failed("%v", err)
		}
		if err := r.a.autoRestart.set(ctx, args.AutoRestart); err != nil {
			return failed("%v", err)
		}
		signal(r.a.hbNow) // the apps see it now, not at the next heartbeat
		if args.AutoRestart {
			r.output(v.CommandID, "stdout", 0, "Starts up automatically after a power failure: on\n")
		} else {
			r.output(v.CommandID, "stdout", 0, "Starts up automatically after a power failure: off\n")
		}
		return ok()
	}
	return cmdResult{status: protocol.CmdFailed, err: protocol.RejectUnsupportedKind + ": " + p.Kind}
}

// power records the power event first (so the hub shows "restarting…"), then acts.
func (r *runner) power(action string, delay time.Duration) {
	time.Sleep(delay)
	ev := protocol.PowerWillRestart
	if action == "shutdown" {
		ev = protocol.PowerWillPowerOff
	}
	r.a.RecordPower(ev)
	if err := r.a.Hooks.PowerAction(context.Background(), action); err != nil {
		r.a.Log.Error("power action failed", "action", action, "err", err)
	}
}

// Update labels come from the machine's own inventory (softwareupdate's
// labels on macOS, package names on Linux), and become arguments of the
// package manager run as root: none may look like an option.
var (
	macUpdateLabel   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._+(),:'-]{0,199}$`)
	linuxPackageName = regexp.MustCompile(`^[A-Za-z0-9_@+][A-Za-z0-9_.+:@~-]{0,199}$`)
)

// maxUpdateLabels caps one command's labels.
const maxUpdateLabels = 1000

// checkUpdateLabels refuses labels that aren't an update label (macOS) or
// a package name (Linux): never one starting with "-" (an option such as
// apt's -oDPkg::Pre-Invoke=…), and never a version, path or URL.
func checkUpdateLabels(goos string, labels []string) error {
	if len(labels) > maxUpdateLabels {
		return fmt.Errorf("args.labels: at most %d", maxUpdateLabels)
	}
	if goos == "windows" {
		return nil // update ids, checked by installWindowsUpdates
	}
	re := linuxPackageName
	if goos == "darwin" {
		re = macUpdateLabel
	}
	for _, l := range labels {
		if !re.MatchString(l) || strings.HasSuffix(l, " ") {
			return fmt.Errorf("args.labels: %q isn't an update label", l)
		}
	}
	return nil
}

func hasTool(name string) bool { _, err := platform.LookPath(name); return err == nil }

// installArgv: the package manager's command for installUpdates (has says
// which tools are installed). Labels are checked (checkUpdateLabels) before.
func installArgv(goos string, has func(string) bool, labels []string, all, restart bool) ([]string, []string) {
	if goos == "darwin" {
		argv := []string{"softwareupdate", "--install", "--agree-to-license"}
		if all {
			argv = append(argv, "--all")
		} else {
			argv = append(argv, labels...)
		}
		if restart {
			argv = append(argv, "--restart")
		}
		return argv, nil
	}
	env := []string{"DEBIAN_FRONTEND=noninteractive"}
	if has("apt-get") {
		if all {
			return []string{"apt-get", "-y", "-o", "Dpkg::Options::=--force-confold", "upgrade"}, env
		}
		// "--": whatever follows is a package, never an option.
		return append([]string{"apt-get", "-y", "-o", "Dpkg::Options::=--force-confold", "install", "--only-upgrade", "--"}, labels...), env
	}
	if has("dnf") {
		return append([]string{"dnf", "-y", "upgrade"}, labels...), nil
	}
	if has("apk") {
		if all {
			return []string{"apk", "upgrade", "--no-interactive"}, nil
		}
		return append([]string{"apk", "upgrade", "--no-interactive", "--"}, labels...), nil
	}
	if has("pacman") {
		if all {
			return []string{"pacman", "-Syu", "--noconfirm"}, nil
		}
		// Arch doesn't support partial upgrades; install the named packages from synced repos.
		return append([]string{"pacman", "-S", "--noconfirm", "--needed", "--"}, labels...), nil
	}
	if has("zypper") {
		if all {
			return []string{"zypper", "--non-interactive", "update"}, nil
		}
		return append([]string{"zypper", "--non-interactive", "update"}, labels...), nil
	}
	return nil, nil
}

// ---- config ----

// applyConfig: a setConfig patch (nil: resetConfig).
func (r *runner) applyConfig(v verified, patch json.RawMessage) cmdResult {
	a := r.a
	cur := a.Config
	var next Config
	if v.Batch.Kind == protocol.KindResetConfig {
		next = Config{AgentConfig: protocol.DefaultAgentConfig()}
	} else {
		var fields map[string]json.RawMessage
		if json.Unmarshal(patch, &fields) != nil {
			return failed("args.patch must be an object")
		}
		for k := range fields {
			if strings.EqualFold(k, "hubURL") || strings.EqualFold(k, "hubCertFingerprint") || strings.EqualFold(k, "hubCA") {
				return failed("%s can only be changed with the 'Move to new hub' flow", k)
			}
		}
		next = cur
		if err := protocol.DecodeArgs(patch, &next.AgentConfig); err != nil {
			return failed("invalid patch: %v", strings.TrimPrefix(err.Error(), "args: "))
		}
	}
	// The hub address and pin always survive (SPEC §6: reset keeps the machine connected).
	next.HubURL, next.HubCertFingerprint, next.HubCA = cur.HubURL, cur.HubCertFingerprint, cur.HubCA
	next.Proxy = cur.Proxy // local to this machine: set with `paddock agent enroll --proxy`
	if err := next.Validate(); err != nil {
		return failed("%v", err)
	}
	if err := SaveConfig(a.Paths.ConfigFile, next); err != nil {
		return failed("save config: %v", err)
	}
	b, _ := json.MarshalIndent(next.AgentConfig, "", "  ")
	r.output(v.CommandID, "stdout", 0, "saved; restarting the agent to apply:\n"+string(b)+"\n")
	res := ok()
	res.afterSend = func() {
		time.Sleep(500 * time.Millisecond) // let the result reach the hub
		a.Log.Info("restarting to apply new configuration")
		a.Hooks.Restart()
	}
	return res
}

// ---- processes ----

func (r *runner) runScript(ctx context.Context, v verified, script, shell string) cmdResult {
	if shell == "" {
		shell = defaultShell()
	}
	if !filepath.IsAbs(shell) {
		return failed("args.shell must be an absolute path")
	}
	if st, err := os.Stat(shell); err != nil || st.IsDir() {
		return failed("shell %s not found", shell)
	}
	cred, home, uname, res := r.resolveUser(ctx, v.Batch.RunAs)
	if res != nil {
		return *res
	}
	exe := shell
	if runsAsRoot(cred) {
		// Not a shell a user could replace (e.g. Homebrew's bash).
		real, err := platform.RootExecutable(shell)
		if err != nil {
			return failed("%v", err)
		}
		exe = real
	}
	// The script goes to a private temp file and is passed as an argument: never
	// interpolated into a command line (SPEC §6, §10).
	dir, err := privateTempDir()
	if err != nil {
		return failed("temp dir: %v", err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, scriptFileName(shell))
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		return failed("write script: %v", err)
	}
	if err := giveTo(cred, dir, path); err != nil {
		return failed("%v", err)
	}
	cmd := scriptCommand(shell, path)
	cmd.Path = exe // argv[0] stays the shell's name
	return r.runCmd(ctx, v, cmd, cred, home, uname, nil)
}

func (r *runner) runArgv(ctx context.Context, v verified, asUser string, argv []string) cmdResult {
	return r.runArgvEnv(ctx, v, asUser, argv, nil)
}

func (r *runner) runArgvEnv(ctx context.Context, v verified, asUser string, argv []string, env []string) cmdResult {
	runAs := "root"
	if asUser != "" {
		runAs = asUser
	}
	cred, home, uname, res := r.resolveUser(ctx, runAs)
	if res != nil {
		return *res
	}
	// Root takes tools only from directories root alone can change; a user
	// may use their own (platform.LookPathAs).
	exe, argv0, err := platform.LookPathAs(asUser, argv[0])
	if err != nil {
		return failed("%v", err)
	}
	cmd := exec.Command(exe, argv[1:]...)
	cmd.Args[0] = argv0
	return r.runCmd(ctx, v, cmd, cred, home, uname, env)
}

func (r *runner) runCmd(ctx context.Context, v verified, cmd *exec.Cmd, cred *credential, home, uname string, env []string) cmdResult {
	setProcAttr(cmd, cred)
	cmd.Env = append(baseEnv(home, uname, runsAsRoot(cred)), env...)
	if st, err := os.Stat(home); err == nil && st.IsDir() {
		cmd.Dir = home
	} else {
		cmd.Dir = rootDir()
	}
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()
	cmd.Stdin = nil
	if err := cmd.Start(); err != nil {
		return failed("start: %v", err)
	}
	var wg sync.WaitGroup
	var outTrunc, errTrunc bool
	wg.Add(2)
	go func() { defer wg.Done(); outTrunc = r.stream(v.CommandID, "stdout", stdout) }()
	go func() { defer wg.Done(); errTrunc = r.stream(v.CommandID, "stderr", stderr) }()

	done := make(chan error, 1)
	go func() { wg.Wait(); done <- cmd.Wait() }()
	var waitErr error
	timedOut := false
	select {
	case waitErr = <-done:
	case <-ctx.Done():
		timedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
		terminate(cmd)
		select {
		case waitErr = <-done:
		case <-time.After(killGrace):
			kill(cmd)
			waitErr = <-done
		}
	}
	res := cmdResult{stdoutTrunc: outTrunc, stderrTrunc: errTrunc}
	var code int64
	var ee *exec.ExitError
	if errors.As(waitErr, &ee) {
		code = int64(ee.ExitCode())
	} else if waitErr != nil {
		code = -1
	}
	res.exit = &code
	switch {
	case timedOut:
		res.status, res.err = protocol.CmdTimedOut, fmt.Sprintf("timeout after %d s", v.Batch.TimeoutSec)
	case ctx.Err() != nil:
		res.status, res.err = protocol.CmdCancelled, "cancelled"
	case code == 0:
		res.status = protocol.CmdSucceeded
	default:
		res.status, res.err = protocol.CmdFailed, fmt.Sprintf("exit status %d", code)
	}
	return res
}

// utf8Locale is a UTF-8 locale that exists on every install: C.UTF-8 on Linux
// (en_US is often missing on minimal images), en_US.UTF-8 on macOS.
func utf8Locale() string {
	if runtime.GOOS == "linux" {
		return "C.UTF-8"
	}
	return "en_US.UTF-8"
}

// flushEvery bounds output latency: bytes are coalesced for at most this long.
const flushEvery = 100 * time.Millisecond

// stream coalesces output into ≤32 KB valid UTF-8 chunks (flushed at 32 KB or
// every 100 ms), up to MaxOutputPerStream; beyond that it keeps draining so the
// process never blocks, and reports truncation.
func (r *runner) stream(id, name string, rd io.Reader) (truncated bool) {
	reads := make(chan []byte, 16)
	go func() {
		buf := make([]byte, chunkSize)
		for {
			n, err := rd.Read(buf)
			if n > 0 {
				reads <- append([]byte(nil), buf[:n]...)
			}
			if err != nil {
				close(reads)
				return
			}
		}
	}()
	var pending []byte
	var seq int64
	sent := 0
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	armed := false
	flush := func(final bool) {
		for len(pending) > 0 {
			n := min(len(pending), chunkSize)
			chunk := pending[:n]
			if !final || n < len(pending) {
				chunk = completeRunes(chunk)
				if len(chunk) == 0 {
					return // only a partial rune so far; wait for more bytes
				}
			}
			pending = pending[len(chunk):]
			if room := MaxOutputPerStream - sent; room > 0 {
				if len(chunk) > room {
					chunk, truncated = completeRunes(chunk[:room]), true
				}
				r.output(id, name, seq, strings.ToValidUTF8(string(chunk), "\uFFFD"))
				seq++
				sent += len(chunk)
			} else {
				truncated = true
			}
			if !final && len(pending) < chunkSize {
				return
			}
		}
	}
	for {
		select {
		case b, ok := <-reads:
			if !ok {
				flush(true)
				return truncated
			}
			r.a.recordTail(id, b)
			pending = append(pending, b...)
			if len(pending) >= chunkSize {
				flush(false)
			}
			if !armed && len(pending) > 0 {
				timer.Reset(flushEvery)
				armed = true
			}
		case <-timer.C:
			armed = false
			flush(false)
			if len(pending) > 0 {
				timer.Reset(flushEvery)
				armed = true
			}
		}
	}
}

// completeRunes drops a trailing incomplete UTF-8 sequence (it stays pending).
func completeRunes(b []byte) []byte {
	for i := 1; i <= utf8.UTFMax && i <= len(b); i++ {
		if utf8.RuneStart(b[len(b)-i]) {
			if !utf8.FullRune(b[len(b)-i:]) {
				return b[:len(b)-i]
			}
			break
		}
	}
	return b
}

func (r *runner) output(id, stream string, seq int64, chunk string) {
	if chunk == "" {
		return
	}
	r.a.sendCmd(protocol.TypeCommandOutput, protocol.CommandOutput{CommandID: id, Stream: stream, Seq: seq, Chunk: chunk})
}

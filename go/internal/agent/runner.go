package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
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

// Hooks isolate actions that must never run during tests on a real machine.
type Hooks struct {
	// PowerAction reboots or powers off the machine ("reboot" | "shutdown").
	PowerAction func(ctx context.Context, action string) error
	// Restart re-executes the agent to apply a new config.
	Restart func()
}

func defaultHooks() Hooks {
	return Hooks{
		PowerAction: func(ctx context.Context, action string) error {
			var argv []string
			switch {
			case runtime.GOOS == "darwin" && action == "reboot":
				argv = []string{"shutdown", "-r", "now"}
			case runtime.GOOS == "darwin":
				argv = []string{"shutdown", "-h", "now"}
			case action == "reboot":
				argv = []string{"systemctl", "reboot"}
			default:
				argv = []string{"systemctl", "poweroff"}
			}
			_, err := platform.Run(ctx, "", argv[0], argv[1:]...)
			return err
		},
		Restart: func() {
			exe, err := os.Executable()
			if err == nil {
				err = syscall.Exec(exe, os.Args, os.Environ())
			}
			// Exec only returns on failure; exiting lets launchd/systemd restart us.
			fmt.Fprintln(os.Stderr, "re-exec failed, exiting for the service manager to restart:", err)
			os.Exit(75)
		},
	}
}

type job struct {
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
	exit                     *int
	status, err              string
	stdoutTrunc, stderrTrunc bool
	afterSend                func() // e.g. reboot after the result is reported
}

func ok() cmdResult { z := 0; return cmdResult{exit: &z, status: protocol.CmdSucceeded} }
func failed(format string, a ...any) cmdResult {
	return cmdResult{status: protocol.CmdFailed, err: fmt.Sprintf(format, a...)}
}

// start queues a verified command (extra commands wait for a slot).
func (r *runner) start(ctx context.Context, v verified) {
	jctx, cancel := context.WithCancel(ctx)
	j := &job{cancel: cancel}
	r.mu.Lock()
	r.running[v.CommandID] = j
	r.mu.Unlock()
	go func() {
		defer func() {
			cancel()
			r.mu.Lock()
			delete(r.running, v.CommandID)
			r.mu.Unlock()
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

func (r *runner) cancel(id string) bool {
	r.mu.Lock()
	j := r.running[id]
	r.mu.Unlock()
	if j == nil {
		return false
	}
	j.mu.Lock()
	j.cancelled = true
	j.mu.Unlock()
	j.cancel()
	return true
}

// ---- dispatch ----

var vmName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func (r *runner) exec(ctx context.Context, v verified) cmdResult {
	p := v.Batch
	timeout := time.Duration(p.TimeoutSec) * time.Second
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := map[string]json.RawMessage{}
	if len(p.Args) > 0 && json.Unmarshal(p.Args, &args) != nil {
		return failed("args must be a JSON object")
	}
	str := func(k string) string {
		var s string
		json.Unmarshal(args[k], &s)
		return s
	}
	a := r.a
	switch p.Kind {
	case protocol.KindShell:
		script := str("script")
		if script == "" {
			return failed("args.script is required")
		}
		return r.runScript(ctx, v, script, str("shell"))

	case protocol.KindRefreshInventory:
		signal(a.invReq)
		return ok()

	case protocol.KindCheckUpdates:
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
		json.Unmarshal(p.Args, &o)
		if !o.All && len(o.Labels) == 0 {
			return failed("args.labels or args.all is required")
		}
		argv, env := installArgv(o.Labels, o.All, o.Restart)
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
		json.Unmarshal(p.Args, &o)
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
		if runtime.GOOS == "darwin" {
			return r.runArgv(ctx, v, "", []string{"pmset", "displaysleepnow"})
		}
		return r.runArgv(ctx, v, "", []string{"loginctl", "lock-sessions"})

	case protocol.KindLimaCtl:
		action, vm := str("action"), str("vm")
		if !vmName.MatchString(vm) {
			return failed("args.vm must be a Lima instance name")
		}
		u := a.Config.LimaUser
		if u == "" {
			if s, _ := a.Platform.Sample(ctx); s.ConsoleUser != nil {
				u = *s.ConsoleUser
			}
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

	case protocol.KindSetConfig, protocol.KindResetConfig:
		return r.applyConfig(v, args)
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

func installArgv(labels []string, all, restart bool) ([]string, []string) {
	if runtime.GOOS == "darwin" {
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
	if _, err := platform.LookPath("apt-get"); err == nil {
		if all {
			return []string{"apt-get", "-y", "-o", "Dpkg::Options::=--force-confold", "upgrade"}, env
		}
		return append([]string{"apt-get", "-y", "-o", "Dpkg::Options::=--force-confold", "install", "--only-upgrade"}, labels...), env
	}
	if _, err := platform.LookPath("dnf"); err == nil {
		return append([]string{"dnf", "-y", "upgrade"}, labels...), nil
	}
	if _, err := platform.LookPath("apk"); err == nil {
		return append([]string{"apk", "upgrade", "--no-interactive"}, labels...), nil
	}
	if _, err := platform.LookPath("pacman"); err == nil {
		if all {
			return []string{"pacman", "-Syu", "--noconfirm"}, nil
		}
		// Arch doesn't support partial upgrades; install the named packages from synced repos.
		return append([]string{"pacman", "-S", "--noconfirm", "--needed"}, labels...), nil
	}
	if _, err := platform.LookPath("zypper"); err == nil {
		if all {
			return []string{"zypper", "--non-interactive", "update"}, nil
		}
		return append([]string{"zypper", "--non-interactive", "update"}, labels...), nil
	}
	return nil, nil
}

// ---- config ----

func (r *runner) applyConfig(v verified, args map[string]json.RawMessage) cmdResult {
	a := r.a
	cur := a.Config
	var next Config
	if v.Batch.Kind == protocol.KindResetConfig {
		next = Config{AgentConfig: protocol.DefaultAgentConfig()}
	} else {
		patch, okPatch := args["patch"]
		if !okPatch {
			return failed("args.patch is required")
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(patch, &fields) != nil {
			return failed("args.patch must be an object")
		}
		for k := range fields {
			if k == "hubURL" || k == "hubCertFingerprint" {
				return failed("%s can only be changed with the 'Move to new hub' flow", k)
			}
		}
		next = cur
		dec := json.NewDecoder(strings.NewReader(string(patch)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&next.AgentConfig); err != nil {
			return failed("invalid patch: %v", err)
		}
	}
	// The hub address and pin always survive (SPEC §6: reset keeps the machine connected).
	next.HubURL, next.HubCertFingerprint = cur.HubURL, cur.HubCertFingerprint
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
		shell = "/bin/sh"
		if runtime.GOOS == "darwin" {
			shell = "/bin/zsh"
		}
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
	// The script goes to a private temp file and is passed as an argument: never
	// interpolated into a command line (SPEC §6, §10).
	dir, err := os.MkdirTemp("", "paddock-cmd-")
	if err != nil {
		return failed("temp dir: %v", err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "script")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		return failed("write script: %v", err)
	}
	if cred != nil {
		os.Chown(dir, int(cred.Uid), int(cred.Gid))
		os.Chown(path, int(cred.Uid), int(cred.Gid))
	}
	cmd := exec.Command(shell, path)
	return r.runCmd(ctx, v, cmd, cred, home, uname, nil)
}

func (r *runner) runArgv(ctx context.Context, v verified, asUser string, argv []string) cmdResult {
	return r.runArgvEnv(ctx, v, asUser, argv, nil)
}

func (r *runner) runArgvEnv(ctx context.Context, v verified, asUser string, argv []string, env []string) cmdResult {
	path, err := platform.LookPath(argv[0])
	if err != nil {
		return failed("%v", err)
	}
	runAs := "root"
	if asUser != "" {
		runAs = asUser
	}
	cred, home, uname, res := r.resolveUser(ctx, runAs)
	if res != nil {
		return *res
	}
	return r.runCmd(ctx, v, exec.Command(path, argv[1:]...), cred, home, uname, env)
}

// resolveUser maps runAs to process credentials. nil cred = run as the agent itself.
func (r *runner) resolveUser(ctx context.Context, runAs string) (*syscall.Credential, string, string, *cmdResult) {
	cur, _ := user.Current()
	name := runAs
	switch runAs {
	case "", "root":
		if os.Geteuid() != 0 {
			res := failed("runAs root requires the agent to run as root (it runs as %s)", cur.Username)
			return nil, "", "", &res
		}
		return nil, "/var/root", "root", nil
	case "consoleUser":
		s, _ := r.a.Platform.Sample(ctx)
		if s.ConsoleUser == nil {
			res := failed("noConsoleUser: nobody is logged in")
			return nil, "", "", &res
		}
		name = *s.ConsoleUser
	}
	u, err := user.Lookup(name)
	if err != nil {
		res := failed("unknown user %s", name)
		return nil, "", "", &res
	}
	if cur != nil && cur.Uid == u.Uid {
		return nil, u.HomeDir, u.Username, nil
	}
	if os.Geteuid() != 0 {
		res := failed("running as %s requires the agent to run as root", name)
		return nil, "", "", &res
	}
	uid, _ := strconv.ParseUint(u.Uid, 10, 32)
	gid, _ := strconv.ParseUint(u.Gid, 10, 32)
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}, u.HomeDir, u.Username, nil
}

func (r *runner) runCmd(ctx context.Context, v verified, cmd *exec.Cmd, cred *syscall.Credential, home, uname string, env []string) cmdResult {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Credential: cred}
	cmd.Env = append([]string{"PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "LANG=" + utf8Locale(),
		"HOME=" + home, "USER=" + uname, "LOGNAME=" + uname}, env...)
	if st, err := os.Stat(home); err == nil && st.IsDir() {
		cmd.Dir = home
	} else {
		cmd.Dir = "/"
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
		pg := -cmd.Process.Pid
		syscall.Kill(pg, syscall.SIGTERM)
		select {
		case waitErr = <-done:
		case <-time.After(killGrace):
			syscall.Kill(pg, syscall.SIGKILL)
			waitErr = <-done
		}
	}
	res := cmdResult{stdoutTrunc: outTrunc, stderrTrunc: errTrunc}
	code := 0
	var ee *exec.ExitError
	if errors.As(waitErr, &ee) {
		code = ee.ExitCode()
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

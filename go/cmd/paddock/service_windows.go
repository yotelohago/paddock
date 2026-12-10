//go:build windows

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/yotelohago/paddock/go/internal/agent"
	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

const (
	serviceName    = "Paddock"
	serviceDisplay = "Paddock Agent"
	serviceDesc    = "Reports this machine's status and inventory to your Paddock hub and runs commands signed by your admin Macs."
)

// runningAsService reports whether the Service Control Manager started us.
func runningAsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

// runService runs `paddock agent run [--dir D]` under the SCM.
func runService() {
	if err := svc.Run(serviceName, &handler{args: os.Args[3:]}); err != nil {
		fmt.Fprintln(os.Stderr, "service:", err)
		os.Exit(1)
	}
}

type handler struct{ args []string }

// Power broadcast event types (winuser.h).
const (
	pbtAPMSuspend         = 0x4
	pbtAPMResumeSuspend   = 0x7
	pbtAPMResumeAutomatic = 0x12
)

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepts = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPreShutdown | svc.AcceptPowerEvent
	status <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- agentRunService(ctx, h.args) }()
	status <- svc.Status{State: svc.Running, Accepts: accepts}

	// waitAck gives the agent a moment to send a power event before Windows goes on.
	waitAck := func(d time.Duration) {
		select {
		case <-platform.PowerAck:
		case <-time.After(d):
		}
	}
	stop := func(event string) {
		status <- svc.Status{State: svc.StopPending, WaitHint: 10000}
		if event != "" {
			platform.NotifyPower(event)
			waitAck(3 * time.Second)
		}
		cancel()
		select {
		case <-done:
		case <-time.After(7 * time.Second):
		}
	}
	for {
		select {
		case err := <-done:
			cancel()
			if err != nil {
				slog.Error("agent stopped", "err", err)
				return true, 1 // non-zero: the recovery actions restart the service
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.PreShutdown, svc.Shutdown:
				// Windows doesn't say whether it is restarting or powering off.
				stop(protocol.PowerWillPowerOff)
				return false, 0
			case svc.Stop:
				stop("")
				return false, 0
			case svc.PowerEvent:
				switch c.EventType {
				case pbtAPMSuspend:
					platform.NotifyPower(protocol.PowerWillSleep)
					waitAck(2 * time.Second)
				case pbtAPMResumeAutomatic, pbtAPMResumeSuspend:
					platform.NotifyPower(protocol.PowerDidWake)
				}
			}
		}
	}
}

// agentRunService is agentRun with the log going to a file (a service has no console).
func agentRunService(ctx context.Context, args []string) error {
	paths, err := agentFlags("run", args, nil)
	if err != nil {
		return err
	}
	if err := agent.SecureDataDir(paths); err != nil {
		return fmt.Errorf("secure data directory: %w", err)
	}
	w, err := newRotatingLog(filepath.Join(filepath.Dir(paths.ConfigFile), "logs", "agent.log"), 10<<20)
	if err != nil {
		return err
	}
	defer w.Close()
	log := setupLogTo(w, false, os.Getenv("PADDOCK_LOG_LEVEL"))
	log.Info("paddock agent service starting", "version", agent.Version)
	cfg, err := agent.LoadConfig(paths.ConfigFile)
	if err != nil {
		log.Error("config", "err", err)
		return err
	}
	a, err := agent.New(cfg, paths, platform.New(), log)
	if err != nil {
		log.Error("start", "err", err)
		return err
	}
	return a.Run(ctx)
}

// rotatingLog keeps agent.log under max bytes, with one previous file.
type rotatingLog struct {
	mu   sync.Mutex
	path string
	max  int64
	f    *os.File
	size int64
}

func newRotatingLog(path string, max int64) (*rotatingLog, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	r := &rotatingLog{path: path, max: max}
	return r, r.open()
}

func (r *rotatingLog) open() error {
	f, err := os.OpenFile(r.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	st, _ := f.Stat()
	r.f, r.size = f, 0
	if st != nil {
		r.size = st.Size()
	}
	return nil
}

func (r *rotatingLog) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.size+int64(len(p)) > r.max {
		r.f.Close()
		os.Remove(r.path + ".1")
		os.Rename(r.path, r.path+".1")
		if err := r.open(); err != nil {
			return 0, err
		}
	}
	n, err := r.f.Write(p)
	r.size += int64(n)
	return n, err
}

func (r *rotatingLog) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.f.Close()
}

var _ io.WriteCloser = (*rotatingLog)(nil)

// ---- paddock agent service install|uninstall|start|stop|status ----

func agentService(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: paddock agent service install [--dir D] | uninstall | start | stop | status | start-if-enrolled")
	}
	switch args[0] {
	case "install":
		return serviceInstall(args[1:])
	case "uninstall":
		return serviceUninstall()
	case "start":
		return withService(func(s *mgr.Service) error { return s.Start() })
	case "start-if-enrolled":
		// Used by the MSI: start (or, after an upgrade, restart) the service
		// only once this machine is enrolled.
		paths := agent.DefaultPaths("")
		if _, err := agent.LoadCredentials(paths); err != nil {
			fmt.Println("not enrolled yet: the service starts after `paddock agent enroll …` and `sc start Paddock`")
			return nil
		}
		return withService(func(s *mgr.Service) error {
			stopAndWait(s)
			return s.Start()
		})
	case "stop":
		return withService(func(s *mgr.Service) error { return stopAndWait(s) })
	case "status":
		return withService(func(s *mgr.Service) error {
			st, err := s.Query()
			if err != nil {
				return err
			}
			fmt.Println(stateName(st.State))
			return nil
		})
	}
	return fmt.Errorf("unknown service command %q", args[0])
}

// programFilesExe is where the installed binary lives (admin-only writable).
func programFilesExe() string {
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	return filepath.Join(pf, "Paddock", "paddock.exe")
}

func serviceInstall(args []string) error {
	fs := flag.NewFlagSet("agent service install", flag.ContinueOnError)
	dir := fs.String("dir", "", "config/state directory (default: %ProgramData%\\Paddock)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	target := programFilesExe()
	// Copy ourselves to Program Files unless we already run from there, so the
	// service never runs a binary a normal user could replace.
	if !samePath(self, target) {
		if err := copyFile(self, target); err != nil {
			return fmt.Errorf("copy to %s: %w", target, err)
		}
	}
	if err := agent.SecureDataDir(agent.DefaultPaths(*dir)); err != nil {
		return fmt.Errorf("secure data directory: %w", err)
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()
	runArgs := []string{"agent", "run"}
	if *dir != "" {
		runArgs = append(runArgs, "--dir", *dir)
	}
	s, err := m.OpenService(serviceName)
	if err == nil {
		// Upgrade: same service, new binary (already copied); restart it.
		defer s.Close()
		stopAndWait(s)
		if err := s.Start(); err != nil {
			return err
		}
		fmt.Println("updated and restarted the Paddock service")
		return nil
	}
	s, err = m.CreateService(serviceName, target, mgr.Config{
		DisplayName: serviceDisplay, Description: serviceDesc, StartType: mgr.StartAutomatic,
	}, runArgs...)
	if err != nil {
		return err
	}
	defer s.Close()
	// Restart after a crash or a non-zero exit (e.g. applying a new config).
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}, 24*60*60); err != nil {
		return err
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return err
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("installed, but starting failed (is this machine enrolled? run `paddock agent enroll …` first): %w", err)
	}
	fmt.Printf("installed and started the %s service (%s)\n", serviceName, target)
	return nil
}

func serviceUninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("the %s service is not installed", serviceName)
	}
	defer s.Close()
	stopAndWait(s)
	if err := s.Delete(); err != nil {
		return err
	}
	fmt.Println("removed the Paddock service; enrollment kept in %ProgramData%\\Paddock (delete that folder to forget this machine)")
	return nil
}

func withService(fn func(*mgr.Service) error) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("the %s service is not installed", serviceName)
	}
	defer s.Close()
	return fn(s)
}

func stopAndWait(s *mgr.Service) error {
	st, err := s.Control(svc.Stop)
	if err != nil {
		return nil // not running
	}
	deadline := time.Now().Add(20 * time.Second)
	for st.State != svc.Stopped && time.Now().Before(deadline) {
		time.Sleep(300 * time.Millisecond)
		if st, err = s.Query(); err != nil {
			return err
		}
	}
	return nil
}

func stateName(s svc.State) string {
	switch s {
	case svc.Running:
		return "running"
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "starting"
	case svc.StopPending:
		return "stopping"
	}
	return fmt.Sprintf("state %d", s)
}

func samePath(a, b string) bool {
	ea, err1 := filepath.EvalSymlinks(a)
	eb, err2 := filepath.EvalSymlinks(b)
	return err1 == nil && err2 == nil && strings.EqualFold(ea, eb)
}

// copyFile writes src to dst via a temporary file, replacing dst. A running
// service binary can't be overwritten, so the old one is moved aside first.
func copyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if _, err := os.Stat(dst); err == nil {
		old := dst + ".old"
		os.Remove(old)
		if err := os.Rename(dst, old); err != nil {
			return err
		}
	}
	return os.Rename(tmp, dst)
}

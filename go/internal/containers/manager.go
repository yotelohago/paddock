package containers

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Engine is one engine found on this machine.
type Engine struct {
	protocol.ContainerEngine
	Socket string
	// Owner: whose engine it is, the user its socket belongs to ("" for
	// root). Its CLIs (compose, run) run as that user, never as root: they
	// read the project's files, which that user controls.
	Owner    string
	ownerErr error
}

// Manager finds engines and answers container requests. Rootful Podman
// usually has no API socket running (podman.socket is opt-in): the manager
// then starts `podman system service` on a private socket while it's being
// asked, and that service stops by itself after a minute without requests.
type Manager struct {
	Log *slog.Logger
	// Hooks for tests; nil uses the real thing.
	Glob func(string) ([]string, error)
	// LookPath finds a tool for running as asUser ("": root, the agent).
	LookPath func(asUser, name string) (string, error)
	Start    func(asUser string, env []string, name string, args ...string) (*exec.Cmd, error)
	// Owner: whose engine a socket is ("": root's).
	Owner func(socket string) (string, error)
	// RootOwned: only root can change this path (compose for root's engine).
	RootOwned func(path string) error
	// RootExecutable: root may run this file (a compose plugin).
	RootExecutable func(path string) error
	GOOS           string
	// pluginPaths replaces composePluginPaths (tests).
	pluginPaths func(goos, asUser string) []string
	// sockets replaces the usual places (tests).
	sockets []candidate

	mu      sync.Mutex
	engines []Engine
	foundAt time.Time
	podman  *transient
}

type transient struct {
	dir, socket string
	done        chan struct{}
}

// discoverEvery: engines are looked for again after this.
const discoverEvery = 30 * time.Second

func NewManager(log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	return &Manager{Log: log}
}

func (m *Manager) glob(p string) ([]string, error) {
	if m.Glob != nil {
		return m.Glob(p)
	}
	return filepath.Glob(p)
}

// lookPath finds a tool for running as asUser: for root, only from
// directories root alone can change (platform.LookPathAs).
func (m *Manager) lookPath(asUser, n string) (string, error) {
	if m.LookPath != nil {
		return m.LookPath(asUser, n)
	}
	exe, _, err := platform.LookPathAs(asUser, n)
	return exe, err
}

func (m *Manager) owner(socket string) (string, error) {
	if m.Owner != nil {
		return m.Owner(socket)
	}
	return socketOwner(socket)
}

func (m *Manager) rootOwned(path string) error {
	if m.RootOwned != nil {
		return m.RootOwned(path)
	}
	return platform.RootOwned(path)
}

func (m *Manager) rootExecutable(path string) error {
	if m.RootExecutable != nil {
		return m.RootExecutable(path)
	}
	_, err := platform.RootExecutable(path)
	return err
}

func (m *Manager) goos() string {
	if m.GOOS != "" {
		return m.GOOS
	}
	return goos
}

// Engines finds the engines (cached for a little while).
func (m *Manager) Engines(ctx context.Context) []Engine {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.engines != nil && time.Since(m.foundAt) < discoverEvery && m.podmanAliveLocked() {
		return m.engines
	}
	m.engines = m.discoverLocked(ctx)
	m.foundAt = time.Now()
	return m.engines
}

func (m *Manager) podmanAliveLocked() bool {
	if m.podman == nil {
		return true
	}
	select {
	case <-m.podman.done:
		return false
	default:
		return true
	}
}

func (m *Manager) discoverLocked(ctx context.Context) []Engine {
	var out []Engine
	seen := map[string]bool{}
	ids := map[string]bool{}
	try := func(c candidate) {
		resolved, ok := isSocket(c.path)
		if !ok || seen[resolved] {
			return
		}
		seen[resolved] = true
		cl := NewClient(c.path)
		vctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		e := Engine{Socket: c.path}
		e.Owner, e.ownerErr = m.owner(c.path)
		tool, _ := m.composeTool(e.Owner)
		e.User, e.Rootless, e.Compose = c.user, c.rootless, e.ownerErr == nil && tool != ""
		b, err := cl.Get(vctx, "/version", nil)
		kind := protocol.EngineDocker
		if c.provider == "" && filepath.Base(c.path) == "podman.sock" {
			kind = protocol.EnginePodman
		}
		if err == nil {
			var v, api string
			if kind, v, api, err = ParseVersion(b); err == nil {
				e.Version, e.APIVersion = v, api
			}
		}
		if err != nil {
			e.Error = clipText("didn't answer: "+err.Error(), 200)
		}
		e.Kind = kind
		e.ID = engineID(kind, c)
		for n := 2; ids[e.ID]; n++ {
			e.ID = engineID(kind, candidate{user: c.user + "-" + strconv.Itoa(n), provider: c.provider})
			if c.user == "" {
				e.ID = kind + "@" + strconv.Itoa(n)
			}
		}
		ids[e.ID] = true
		out = append(out, e)
	}
	cands := m.sockets
	if cands == nil {
		cands = candidates(m.goos(), m.glob)
	}
	for _, c := range cands {
		try(c)
	}
	// Rootful Podman without its socket: a private, short-lived service.
	hasRootfulPodman := false
	for _, e := range out {
		if e.Kind == protocol.EnginePodman && e.User == "" {
			hasRootfulPodman = true
		}
	}
	// Root's own podman only (never one a user installed, e.g. Linuxbrew's).
	if !hasRootfulPodman && m.goos() == "linux" && os.Geteuid() == 0 {
		if _, err := m.lookPath("", "podman"); err == nil {
			if sock, err := m.podmanServiceLocked(); err != nil {
				m.Log.Warn("podman api service", "err", err)
				out = append(out, Engine{ContainerEngine: protocol.ContainerEngine{ID: protocol.EnginePodman, Kind: protocol.EnginePodman,
					Error: clipText("podman's API service didn't start: "+err.Error(), 200)}})
			} else {
				try(candidate{path: sock})
				for i := range out {
					if out[i].Socket == sock {
						out[i].ID = protocol.EnginePodman
					}
				}
			}
		}
	}
	// The machine's own engines first, then users' own.
	sort.SliceStable(out, func(i, j int) bool { return (out[i].User == "") && (out[j].User != "") })
	return out
}

// podmanServiceLocked starts (or reuses) `podman system service` on a
// private socket; it exits on its own after 60 s without requests.
func (m *Manager) podmanServiceLocked() (string, error) {
	if m.podman != nil && m.podmanAliveLocked() {
		if NewClient(m.podman.socket).Ping(context.Background()) {
			return m.podman.socket, nil
		}
	}
	dir, err := os.MkdirTemp("", "paddock-podman-")
	if err != nil {
		return "", err
	}
	sock := filepath.Join(dir, "podman.sock")
	start := m.Start
	if start == nil {
		start = platform.Start
	}
	cmd, err := start("", nil, "podman", "system", "service", "--time=60", "unix://"+sock)
	if err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	t := &transient{dir: dir, socket: sock, done: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		os.RemoveAll(dir)
		close(t.done)
	}()
	m.podman = t
	cl := NewClient(sock)
	for i := 0; i < 50; i++ {
		select {
		case <-t.done:
			return "", errors.New("exited")
		default:
		}
		if _, err := os.Stat(sock); err == nil && cl.Ping(context.Background()) {
			return sock, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return "", errors.New("no socket after 5 s")
}

// composeTool is the compose command available to asUser ("": root):
// "docker compose" (the CLI plugin), "docker-compose", or "". For root, any
// compose plugin the docker CLI could pick must be one root alone can
// change, or compose isn't offered (the CLI runs the first it finds).
func (m *Manager) composeTool(asUser string) (string, error) {
	if _, err := m.lookPath(asUser, "docker"); err == nil {
		found := false
		paths := composePluginPaths
		if m.pluginPaths != nil {
			paths = m.pluginPaths
		}
		for _, p := range paths(m.goos(), asUser) {
			st, err := os.Stat(p)
			if err != nil || st.IsDir() {
				continue
			}
			if asUser == "" {
				if err := m.rootExecutable(p); err != nil {
					return "", fmt.Errorf("the compose plugin %s isn't safe to run as root: %v", p, err)
				}
			}
			found = true
		}
		if found {
			return "docker compose", nil
		}
	}
	if _, err := m.lookPath(asUser, "docker-compose"); err == nil {
		return "docker-compose", nil
	}
	return "", nil
}

// composePluginPaths: where the docker CLI looks for its compose plugin
// when it runs as asUser ("": root).
func composePluginPaths(goos, asUser string) []string {
	ps := []string{"/usr/local/lib/docker/cli-plugins/docker-compose", "/usr/local/libexec/docker/cli-plugins/docker-compose",
		"/usr/lib/docker/cli-plugins/docker-compose", "/usr/libexec/docker/cli-plugins/docker-compose"}
	if asUser == "" {
		ps = append(ps, "/root/.docker/cli-plugins/docker-compose", "/var/root/.docker/cli-plugins/docker-compose")
	} else if u, err := user.Lookup(asUser); err == nil && u.HomeDir != "" {
		ps = append(ps, filepath.Join(u.HomeDir, ".docker", "cli-plugins", "docker-compose"))
	}
	if goos == "darwin" {
		ps = append(ps, "/Applications/Docker.app/Contents/Resources/cli-plugins/docker-compose")
		if asUser != "" {
			ps = append(ps, "/opt/homebrew/lib/docker/cli-plugins/docker-compose")
		}
	}
	return ps
}

// Engine returns the engine with this id.
func (m *Manager) Engine(ctx context.Context, id string) (Engine, error) {
	for _, e := range m.Engines(ctx) {
		if e.ID == id {
			if e.Socket == "" {
				return e, errors.New(e.Error)
			}
			return e, nil
		}
	}
	return Engine{}, fmt.Errorf("no %s engine on this machine", id)
}

// ---- reading ----

type snapshot struct {
	containers []protocol.Container
	labels     map[string]map[string]string
	images     []protocol.ContainerImage
	volumes    []protocol.ContainerVolume
}

func (m *Manager) read(ctx context.Context, e Engine, full bool) (snapshot, error) {
	var s snapshot
	cl := NewClient(e.Socket)
	b, err := cl.Get(ctx, "/containers/json", url.Values{"all": {"1"}})
	if err != nil {
		return s, err
	}
	if s.containers, err = ParseContainers(e.ID, b); err != nil {
		return s, err
	}
	s.labels = ContainerLabels(b)
	ib, err := cl.Get(ctx, "/images/json", nil)
	if err != nil {
		return s, err
	}
	if s.images, err = ParseImages(e.ID, ib, s.containers); err != nil {
		return s, err
	}
	if !full {
		return s, nil
	}
	if vb, err := cl.Get(ctx, "/volumes", nil); err == nil {
		s.volumes, _ = ParseVolumes(e.ID, vb, s.containers)
	}
	return s, nil
}

// Inventory: the engines with their counts (for the machine's inventory).
func (m *Manager) Inventory(ctx context.Context) []protocol.ContainerEngine {
	var out []protocol.ContainerEngine
	for _, e := range m.Engines(ctx) {
		ce := e.ContainerEngine
		if e.Socket != "" && ce.Error == "" {
			if s, err := m.read(ctx, e, false); err != nil {
				ce.Error = clipText(err.Error(), 200)
			} else {
				Counts(&ce, s.containers)
				ce.Images = len(s.images)
			}
		}
		out = append(out, ce)
	}
	return out
}

// Overview answers an overview request: every engine (or one) with its
// containers, images, volumes and compose projects.
func (m *Manager) Overview(ctx context.Context, req protocol.ContainerRequest) protocol.ContainerResponse {
	resp := protocol.ContainerResponse{RequestID: req.RequestID, Engines: []protocol.ContainerEngine{}}
	engines := m.Engines(ctx)
	if req.Engine != "" {
		var one []Engine
		for _, e := range engines {
			if e.ID == req.Engine {
				one = append(one, e)
			}
		}
		if len(one) == 0 {
			resp.Error = fmt.Sprintf("no %s engine on this machine", req.Engine)
		}
		engines = one
	}
	for _, e := range engines {
		ce := e.ContainerEngine
		if e.Socket == "" || ce.Error != "" {
			resp.Engines = append(resp.Engines, ce)
			continue
		}
		s, err := m.read(ctx, e, true)
		if err != nil {
			ce.Error = clipText(err.Error(), 200)
			resp.Engines = append(resp.Engines, ce)
			continue
		}
		Counts(&ce, s.containers)
		ce.Images = len(s.images)
		resp.Engines = append(resp.Engines, ce)
		m.enrich(ctx, e, s.containers, req.Stats)
		resp.Containers = append(resp.Containers, s.containers...)
		resp.Images = append(resp.Images, s.images...)
		resp.Volumes = append(resp.Volumes, s.volumes...)
		resp.ComposeProjects = append(resp.ComposeProjects, ComposeProjects(e.ID, s.containers, s.labels)...)
	}
	if len(resp.Containers) > protocol.MaxContainers {
		resp.Containers, resp.Truncated = resp.Containers[:protocol.MaxContainers], true
	}
	if len(resp.Images) > protocol.MaxContainerImages {
		resp.Images, resp.Truncated = resp.Images[:protocol.MaxContainerImages], true
	}
	if len(resp.Volumes) > protocol.MaxVolumes {
		resp.Volumes, resp.Truncated = resp.Volumes[:protocol.MaxVolumes], true
	}
	resp.SampledAt = time.Now().UTC()
	return resp
}

// enrich adds start/finish times and restart policies (inspect) and, when
// asked, stats of running containers; a few at a time, bounded in time.
func (m *Manager) enrich(ctx context.Context, e Engine, cs []protocol.Container, stats bool) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	cl := NewClient(e.Socket)
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i := range cs {
		if i >= 300 {
			break
		}
		wg.Add(1)
		go func(c *protocol.Container) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if b, err := cl.Get(ctx, "/containers/"+c.ID+"/json", nil); err == nil {
				if in, err := ParseInspect(b); err == nil {
					in.Apply(c)
				}
			}
			if stats && c.State == protocol.ContainerRunning {
				if b, err := cl.Get(ctx, "/containers/"+c.ID+"/stats", url.Values{"stream": {"false"}}); err == nil {
					if st, err := ParseStats(b); err == nil {
						c.Stats = &st
					}
				}
			}
		}(&cs[i])
	}
	wg.Wait()
}

// Logs answers a logs request: the container's latest lines (after Since).
func (m *Manager) Logs(ctx context.Context, req protocol.ContainerRequest) protocol.ContainerResponse {
	resp := protocol.ContainerResponse{RequestID: req.RequestID, Engines: []protocol.ContainerEngine{}}
	defer func() { resp.SampledAt = time.Now().UTC() }()
	fail := func(err error) protocol.ContainerResponse {
		resp.Error = clipText(err.Error(), 300)
		resp.SampledAt = time.Now().UTC()
		return resp
	}
	if !protocol.ValidContainerRef(req.Container) {
		return fail(errors.New("container must be a container id or name"))
	}
	e, err := m.Engine(ctx, req.Engine)
	if err != nil {
		return fail(err)
	}
	resp.Engines = append(resp.Engines, e.ContainerEngine)
	cl := NewClient(e.Socket)
	ib, err := cl.Get(ctx, "/containers/"+req.Container+"/json", nil)
	if IsNotFound(err) {
		return fail(fmt.Errorf("no such container: %s", req.Container))
	} else if err != nil {
		return fail(err)
	}
	in, _ := ParseInspect(ib)
	tail := req.Tail
	if tail <= 0 {
		tail = protocol.DefaultLogTail
	}
	tail = min(tail, protocol.MaxLogTail)
	q := url.Values{"stdout": {"1"}, "stderr": {"1"}, "timestamps": {"1"}, "tail": {strconv.Itoa(tail)}}
	if req.Since != nil {
		q.Set("since", fmt.Sprintf("%d.%09d", req.Since.Unix(), req.Since.Nanosecond()))
	}
	b, err := cl.Get(ctx, "/containers/"+req.Container+"/logs", q)
	if err != nil {
		return fail(err)
	}
	lines, trunc := ParseLogs(b, in.Tty, req.Since)
	if lines == nil {
		lines = []protocol.ContainerLogLine{}
	}
	resp.Logs = &protocol.ContainerLogs{Container: req.Container, Lines: lines, Truncated: trunc}
	return resp
}

// ---- for commands ----

// ComposeProject finds a project's directory and files from its containers' labels.
func (m *Manager) ComposeProject(ctx context.Context, e Engine, name string) (protocol.ComposeProject, error) {
	cl := NewClient(e.Socket)
	b, err := cl.Get(ctx, "/containers/json", url.Values{"all": {"1"}, "filters": {`{"label":["` + labelProject + `=` + name + `"]}`}})
	if err != nil {
		return protocol.ComposeProject{}, err
	}
	cs, err := ParseContainers(e.ID, b)
	if err != nil {
		return protocol.ComposeProject{}, err
	}
	for _, p := range ComposeProjects(e.ID, cs, ContainerLabels(b)) {
		if p.Name == name {
			return p, nil
		}
	}
	return protocol.ComposeProject{}, fmt.Errorf("no compose project %q on %s", name, e.ID)
}

package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Containers (Docker and Podman). The agent finds the engines on its machine
// and reports them in its inventory (with counts); everything else is asked
// for live while an admin looks at it, like the process list, and nothing is
// stored on the hub. Changes are signed `container` commands.
const (
	TypeContainerRequest  = "containerRequest"  // hub -> agent
	TypeContainerResponse = "containerResponse" // agent -> hub

	// KindContainer: args ContainerArgs (an action on one engine).
	KindContainer = "container"
)

// What a containerRequest asks for.
const (
	ContainerOpOverview = "overview" // engines, containers, images, volumes, compose projects
	ContainerOpLogs     = "logs"     // one container's latest log lines
)

// Caps on what one response carries.
const (
	MaxContainers      = 1000
	MaxContainerImages = 1000
	MaxVolumes         = 1000
	MaxLogTail         = 5000
	DefaultLogTail     = 200
	MaxLogLineLen      = 4096
	MaxLogBytes        = 512 << 10
)

// Container engine kinds.
const (
	EngineDocker = "docker"
	EnginePodman = "podman"
)

// ContainerEngine is one Docker or Podman engine on a machine.
type ContainerEngine struct {
	// ID names the engine on this machine: "docker", "podman", or
	// "<kind>@<user>" for a user's own (rootless, Docker Desktop) engine.
	ID         string `json:"id"`
	Kind       string `json:"kind"` // docker | podman
	Version    string `json:"version,omitempty"`
	APIVersion string `json:"apiVersion,omitempty"`
	Rootless   bool   `json:"rootless,omitempty"`
	User       string `json:"user,omitempty"`
	Running    int    `json:"running"`
	Stopped    int    `json:"stopped"` // created, exited, dead
	Paused     int    `json:"paused,omitempty"`
	Images     int    `json:"images,omitempty"`
	// Compose: a compose tool is installed, so compose projects can be
	// started and stopped from Paddock.
	Compose bool `json:"compose,omitempty"`
	// Error: the engine was found but didn't answer (counts are then zero).
	Error string `json:"error,omitempty"`
}

type ContainerRequest struct {
	RequestID string `json:"requestId"`
	Op        string `json:"op"` // overview | logs
	// Engine limits an overview to one engine; logs need it.
	Engine    string     `json:"engine,omitempty"`
	Container string     `json:"container,omitempty"` // logs: id or name
	Tail      int        `json:"tail,omitempty"`      // logs: lines (default 200, at most 5000)
	Since     *time.Time `json:"since,omitempty"`     // logs: only lines after this (follow)
	Stats     bool       `json:"stats,omitempty"`     // overview: CPU, memory and network of running containers
}

type ContainerResponse struct {
	RequestID       string            `json:"requestId"`
	MachineID       string            `json:"machineId,omitempty"` // set by the hub in API responses
	SampledAt       time.Time         `json:"sampledAt"`
	Error           string            `json:"error,omitempty"`
	Engines         []ContainerEngine `json:"engines"`
	Containers      []Container       `json:"containers,omitempty"`
	Images          []ContainerImage  `json:"images,omitempty"`
	Volumes         []ContainerVolume `json:"volumes,omitempty"`
	ComposeProjects []ComposeProject  `json:"composeProjects,omitempty"`
	Logs            *ContainerLogs    `json:"logs,omitempty"`
	Truncated       bool              `json:"truncated,omitempty"`
}

// Container states (the engines' own words).
const (
	ContainerRunning    = "running"
	ContainerPaused     = "paused"
	ContainerRestarting = "restarting"
	ContainerCreated    = "created"
	ContainerExited     = "exited"
	ContainerRemoving   = "removing"
	ContainerDead       = "dead"
)

type Container struct {
	Engine         string          `json:"engine"`
	ID             string          `json:"id"`
	Name           string          `json:"name"`
	Image          string          `json:"image"`
	ImageID        string          `json:"imageId,omitempty"`
	Command        string          `json:"command,omitempty"`
	State          string          `json:"state"`
	Status         string          `json:"status,omitempty"` // the engine's text ("Up 2 hours")
	CreatedAt      time.Time       `json:"createdAt"`
	StartedAt      *time.Time      `json:"startedAt,omitempty"`
	FinishedAt     *time.Time      `json:"finishedAt,omitempty"`
	ExitCode       *int            `json:"exitCode,omitempty"`
	RestartPolicy  string          `json:"restartPolicy,omitempty"`
	Ports          []ContainerPort `json:"ports,omitempty"`
	Volumes        []string        `json:"volumes,omitempty"` // named volumes it uses
	ComposeProject string          `json:"composeProject,omitempty"`
	ComposeService string          `json:"composeService,omitempty"`
	Stats          *ContainerStats `json:"stats,omitempty"`
}

type ContainerPort struct {
	IP          string `json:"ip,omitempty"`
	PrivatePort int    `json:"privatePort"`
	PublicPort  int    `json:"publicPort,omitempty"`
	Protocol    string `json:"protocol"`
}

type ContainerStats struct {
	CPUPercent    float64 `json:"cpuPercent"` // of one core
	MemBytes      uint64  `json:"memBytes"`
	MemLimitBytes uint64  `json:"memLimitBytes,omitempty"`
	NetRxBytes    uint64  `json:"netRxBytes"`
	NetTxBytes    uint64  `json:"netTxBytes"`
	PIDs          int     `json:"pids,omitempty"`
}

type ContainerImage struct {
	Engine     string    `json:"engine"`
	ID         string    `json:"id"`
	Tags       []string  `json:"tags,omitempty"` // repo:tag
	SizeBytes  int64     `json:"sizeBytes"`
	CreatedAt  time.Time `json:"createdAt"`
	Containers int       `json:"containers"` // containers using it (any state)
	Dangling   bool      `json:"dangling,omitempty"`
}

type ContainerVolume struct {
	Engine         string     `json:"engine"`
	Name           string     `json:"name"`
	Driver         string     `json:"driver,omitempty"`
	Mountpoint     string     `json:"mountpoint,omitempty"`
	CreatedAt      *time.Time `json:"createdAt,omitempty"`
	ComposeProject string     `json:"composeProject,omitempty"`
	Containers     int        `json:"containers"`
}

// Compose project statuses.
const (
	ComposeRunning = "running"
	ComposePartial = "partial"
	ComposeStopped = "stopped"
)

// ComposeProject is read from the containers' compose labels.
type ComposeProject struct {
	Engine      string   `json:"engine"`
	Name        string   `json:"name"`
	WorkingDir  string   `json:"workingDir,omitempty"`
	ConfigFiles []string `json:"configFiles,omitempty"`
	Services    []string `json:"services"`
	Running     int      `json:"running"`
	Total       int      `json:"total"`
	Status      string   `json:"status"` // running | partial | stopped
}

type ContainerLogs struct {
	Container string             `json:"container"`
	Lines     []ContainerLogLine `json:"lines"`
	Truncated bool               `json:"truncated,omitempty"`
}

type ContainerLogLine struct {
	At     *time.Time `json:"at,omitempty"`
	Stream string     `json:"stream"` // stdout | stderr
	Text   string     `json:"text"`
}

// ---- the signed command ----

// Container actions (args.action of a `container` command).
const (
	ContainerStart          = "start"
	ContainerStop           = "stop"
	ContainerRestart        = "restart"
	ContainerKill           = "kill"
	ContainerRemove         = "remove"
	ContainerImageRemove    = "imageRemove"
	ContainerImagePull      = "imagePull"
	ContainerComposeUp      = "composeUp"
	ContainerComposeDown    = "composeDown"
	ContainerComposeRestart = "composeRestart"
	ContainerComposePull    = "composePull"
	ContainerRun            = "run"
)

// ContainerArgs are a `container` command's args.
type ContainerArgs struct {
	Engine    string            `json:"engine"`
	Action    string            `json:"action"`
	Container string            `json:"container,omitempty"` // id or name
	Image     string            `json:"image,omitempty"`     // imageRemove (id or ref), imagePull (ref)
	Project   string            `json:"project,omitempty"`   // compose actions
	Force     bool              `json:"force,omitempty"`     // remove, imageRemove
	Run       *ContainerRunSpec `json:"run,omitempty"`
}

// ContainerRunSpec is a saved `docker run`: every part is its own argument,
// never a shell string.
type ContainerRunSpec struct {
	Image   string   `json:"image"`
	Name    string   `json:"name,omitempty"`
	Ports   []string `json:"ports,omitempty"`   // "8080:80", "127.0.0.1:5432:5432/tcp"
	Env     []string `json:"env,omitempty"`     // "KEY=value"
	Volumes []string `json:"volumes,omitempty"` // "data:/data", "/srv/www:/usr/share/nginx/html:ro"
	Restart string   `json:"restart,omitempty"` // no | always | unless-stopped | on-failure[:N]
	Args    []string `json:"args,omitempty"`    // extra `run` options, one argument each
	Command []string `json:"command,omitempty"` // after the image
}

var (
	reEngineID   = regexp.MustCompile(`^(docker|podman)(@[A-Za-z0-9_][A-Za-z0-9_.-]{0,63})?$`)
	reContainer  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	reImageRef   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@+-]{0,254}$`)
	reProject    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	rePort       = regexp.MustCompile(`^((\[[0-9A-Fa-f:.]+\]|[0-9.]+):)?([0-9]{1,5}(-[0-9]{1,5})?:)?[0-9]{1,5}(-[0-9]{1,5})?(/(tcp|udp|sctp))?$`)
	reEnv        = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]*(=.*)?$`)
	reRestart    = regexp.MustCompile(`^(no|always|unless-stopped|on-failure(:[0-9]{1,4})?)$`)
	reEngineKind = regexp.MustCompile(`^(docker|podman)`)
)

// ValidEngineID says whether s can name an engine.
func ValidEngineID(s string) bool { return reEngineID.MatchString(s) }

// EngineKindOf is "docker" or "podman" for a valid engine id.
func EngineKindOf(id string) string { return reEngineKind.FindString(id) }

// ValidContainerRef: a container id or name (never starts with "-").
func ValidContainerRef(s string) bool { return reContainer.MatchString(s) }

// ValidImageRef: an image reference or id (never starts with "-").
func ValidImageRef(s string) bool { return reImageRef.MatchString(s) && !strings.Contains(s, "..") }

// ValidComposeProject: a compose project name.
func ValidComposeProject(s string) bool { return reProject.MatchString(s) }

// ParseContainerArgs reads and checks a `container` command's args. The hub
// refuses bad ones early; agents check them again before acting.
func ParseContainerArgs(raw json.RawMessage) (ContainerArgs, error) {
	var a ContainerArgs
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return a, fmt.Errorf("args: %v", err)
	}
	if !ValidEngineID(a.Engine) {
		return a, errors.New("args.engine must be docker, podman or <engine>@<user>")
	}
	switch a.Action {
	case ContainerStart, ContainerStop, ContainerRestart, ContainerKill, ContainerRemove:
		if !ValidContainerRef(a.Container) {
			return a, errors.New("args.container must be a container id or name")
		}
	case ContainerImageRemove, ContainerImagePull:
		if !ValidImageRef(a.Image) {
			return a, errors.New("args.image must be an image reference")
		}
	case ContainerComposeUp, ContainerComposeDown, ContainerComposeRestart, ContainerComposePull:
		if !ValidComposeProject(a.Project) {
			return a, errors.New("args.project must be a compose project name")
		}
	case ContainerRun:
		if a.Run == nil {
			return a, errors.New("args.run is required")
		}
		if err := a.Run.Validate(); err != nil {
			return a, err
		}
	default:
		return a, fmt.Errorf("args.action %q isn't a container action", a.Action)
	}
	return a, nil
}

// Validate checks a run spec (each part is one argument; none may smuggle a
// NUL or a newline, and none of image or name may look like an option).
func (r ContainerRunSpec) Validate() error {
	if !ValidImageRef(r.Image) {
		return errors.New("run.image must be an image reference")
	}
	if r.Name != "" && !ValidContainerRef(r.Name) {
		return errors.New("run.name: letters, digits, '.', '_' and '-' only")
	}
	if r.Restart != "" && !reRestart.MatchString(r.Restart) {
		return errors.New("run.restart must be no, always, unless-stopped or on-failure[:N]")
	}
	total := len(r.Ports) + len(r.Env) + len(r.Volumes) + len(r.Args) + len(r.Command)
	if total > 200 {
		return errors.New("run: too many arguments")
	}
	for _, p := range r.Ports {
		if !rePort.MatchString(p) {
			return fmt.Errorf("run.ports: %q isn't [ip:]host:container[/proto]", p)
		}
	}
	for _, e := range r.Env {
		if !reEnv.MatchString(e) || badArg(e) {
			return fmt.Errorf("run.env: %q isn't KEY=value", clip(e))
		}
	}
	for _, v := range r.Volumes {
		if v == "" || strings.HasPrefix(v, "-") || badArg(v) {
			return fmt.Errorf("run.volumes: %q isn't source:target[:options]", clip(v))
		}
	}
	for _, a := range append(append([]string{}, r.Args...), r.Command...) {
		if badArg(a) {
			return fmt.Errorf("run: argument %q has a newline or NUL or is too long", clip(a))
		}
	}
	return nil
}

func badArg(s string) bool { return len(s) > 4096 || strings.ContainsAny(s, "\x00\n\r") }

func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}

// RunArgv is the `run` part of a docker/podman command line for the spec
// (after the engine's own global options): run -d [--name n] [-p …] [-e …]
// [-v …] [--restart r] [extra args…] image [command…].
func (r ContainerRunSpec) RunArgv() []string {
	argv := []string{"run", "-d"}
	if r.Name != "" {
		argv = append(argv, "--name", r.Name)
	}
	for _, p := range r.Ports {
		argv = append(argv, "-p", p)
	}
	for _, e := range r.Env {
		argv = append(argv, "-e", e)
	}
	for _, v := range r.Volumes {
		argv = append(argv, "-v", v)
	}
	if r.Restart != "" {
		argv = append(argv, "--restart", r.Restart)
	}
	argv = append(argv, r.Args...)
	argv = append(argv, r.Image)
	return append(argv, r.Command...)
}

// Describe says what the command does, for the audit log ("restart shop-web-1").
func (a ContainerArgs) Describe() string {
	switch a.Action {
	case ContainerImageRemove:
		return "remove image " + a.Image
	case ContainerImagePull:
		return "pull image " + a.Image
	case ContainerComposeUp:
		return "compose up " + a.Project
	case ContainerComposeDown:
		return "compose down " + a.Project
	case ContainerComposeRestart:
		return "compose restart " + a.Project
	case ContainerComposePull:
		return "compose pull " + a.Project
	case ContainerRun:
		if a.Run != nil {
			if a.Run.Name != "" {
				return "run " + a.Run.Name + " (" + a.Run.Image + ")"
			}
			return "run " + a.Run.Image
		}
	}
	return a.Action + " " + a.Container
}

// Package containers talks to Docker and Podman engines over their local
// unix sockets with the Engine API (Podman serves the same Docker-compatible
// API), and to their CLIs with argv lists for compose and `run`. The parsers
// here are OS-agnostic and unit-tested against real Engine API answers.
package containers

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Compose labels (docker compose; podman-compose sets the same ones).
const (
	labelProject     = "com.docker.compose.project"
	labelService     = "com.docker.compose.service"
	labelWorkingDir  = "com.docker.compose.project.working_dir"
	labelConfigFiles = "com.docker.compose.project.config_files"
	labelOneOff      = "com.docker.compose.oneoff"
	labelVolume      = "com.docker.compose.volume"
)

// ---- Engine API shapes (only the fields used) ----

type apiVersion struct {
	Version    string `json:"Version"`
	APIVersion string `json:"ApiVersion"`
	Components []struct {
		Name string `json:"Name"`
	} `json:"Components"`
}

type apiContainer struct {
	ID      string            `json:"Id"`
	Names   []string          `json:"Names"`
	Image   string            `json:"Image"`
	ImageID string            `json:"ImageID"`
	Command string            `json:"Command"`
	Created int64             `json:"Created"`
	State   string            `json:"State"`
	Status  string            `json:"Status"`
	Labels  map[string]string `json:"Labels"`
	Ports   []struct {
		IP          string `json:"IP"`
		PrivatePort int    `json:"PrivatePort"`
		PublicPort  int    `json:"PublicPort"`
		Type        string `json:"Type"`
	} `json:"Ports"`
	Mounts []struct {
		Type string `json:"Type"`
		Name string `json:"Name"`
	} `json:"Mounts"`
}

type apiImage struct {
	ID         string   `json:"Id"`
	RepoTags   []string `json:"RepoTags"`
	Created    int64    `json:"Created"`
	Size       int64    `json:"Size"`
	Containers int      `json:"Containers"`
}

type apiVolumes struct {
	Volumes []struct {
		Name       string            `json:"Name"`
		Driver     string            `json:"Driver"`
		Mountpoint string            `json:"Mountpoint"`
		CreatedAt  string            `json:"CreatedAt"`
		Labels     map[string]string `json:"Labels"`
	} `json:"Volumes"`
}

type apiInspect struct {
	ID    string `json:"Id"`
	State struct {
		Status     string `json:"Status"`
		Running    bool   `json:"Running"`
		ExitCode   int64  `json:"ExitCode"`
		StartedAt  string `json:"StartedAt"`
		FinishedAt string `json:"FinishedAt"`
	} `json:"State"`
	Config struct {
		Tty bool `json:"Tty"`
	} `json:"Config"`
	HostConfig struct {
		RestartPolicy struct {
			Name              string `json:"Name"`
			MaximumRetryCount int    `json:"MaximumRetryCount"`
		} `json:"RestartPolicy"`
	} `json:"HostConfig"`
}

type cpuStats struct {
	CPUUsage struct {
		TotalUsage uint64 `json:"total_usage"`
	} `json:"cpu_usage"`
	SystemCPUUsage uint64 `json:"system_cpu_usage"`
	OnlineCPUs     int    `json:"online_cpus"`
}

type apiStats struct {
	CPUStats    cpuStats `json:"cpu_stats"`
	PreCPUStats cpuStats `json:"precpu_stats"`
	MemoryStats struct {
		Usage uint64            `json:"usage"`
		Limit uint64            `json:"limit"`
		Stats map[string]uint64 `json:"stats"`
	} `json:"memory_stats"`
	Networks map[string]struct {
		RxBytes uint64 `json:"rx_bytes"`
		TxBytes uint64 `json:"tx_bytes"`
	} `json:"networks"`
	PidsStats struct {
		Current int `json:"current"`
	} `json:"pids_stats"`
}

// ---- parsers ----

// ParseVersion reads /version: the kind (Podman says so in its components),
// version and API version.
func ParseVersion(b []byte) (kind, version, api string, err error) {
	var v apiVersion
	if err = json.Unmarshal(b, &v); err != nil {
		return "", "", "", err
	}
	kind = protocol.EngineDocker
	for _, c := range v.Components {
		if strings.Contains(strings.ToLower(c.Name), "podman") {
			kind = protocol.EnginePodman
		}
	}
	return kind, v.Version, v.APIVersion, nil
}

// ParseContainers reads /containers/json?all=1.
func ParseContainers(engine string, b []byte) ([]protocol.Container, error) {
	var raw []apiContainer
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	out := make([]protocol.Container, 0, len(raw))
	for _, c := range raw {
		name := c.ID
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		ct := protocol.Container{Engine: engine, ID: c.ID, Name: name, Image: c.Image, ImageID: c.ImageID,
			Command: clipText(c.Command, 512), State: normalState(c.State), Status: c.Status,
			CreatedAt:      time.Unix(c.Created, 0).UTC(),
			ComposeProject: c.Labels[labelProject], ComposeService: c.Labels[labelService]}
		seen := map[string]bool{}
		for _, p := range c.Ports {
			// Docker lists a published port once per address family; one is enough.
			addr := p.IP
			if addr == "0.0.0.0" || addr == "::" {
				addr = "any"
			}
			key := fmt.Sprintf("%d|%d|%s|%s", p.PrivatePort, p.PublicPort, p.Type, addr)
			if seen[key] {
				continue
			}
			seen[key] = true
			proto := p.Type
			if proto == "" {
				proto = "tcp"
			}
			ct.Ports = append(ct.Ports, protocol.ContainerPort{IP: p.IP, PrivatePort: p.PrivatePort, PublicPort: p.PublicPort, Protocol: proto})
		}
		for _, m := range c.Mounts {
			if m.Type == "volume" && m.Name != "" {
				ct.Volumes = append(ct.Volumes, m.Name)
			}
		}
		out = append(out, ct)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].State == protocol.ContainerRunning) != (out[j].State == protocol.ContainerRunning) {
			return out[i].State == protocol.ContainerRunning
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func itoa(n int) string { return strconv.Itoa(n) }

func normalState(s string) string {
	s = strings.ToLower(s)
	switch s {
	case "stopped", "configured", "initialized":
		return protocol.ContainerExited // Podman's words for "not running"
	case "":
		return protocol.ContainerCreated
	}
	return s
}

// ParseImages reads /images/json. Docker reports Containers as -1 unless
// asked for usage, so in-use counts come from the containers.
func ParseImages(engine string, b []byte, containers []protocol.Container) ([]protocol.ContainerImage, error) {
	var raw []apiImage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	use := map[string]int{}
	for _, c := range containers {
		if c.ImageID != "" {
			use[c.ImageID]++
		}
	}
	out := make([]protocol.ContainerImage, 0, len(raw))
	for _, im := range raw {
		var tags []string
		for _, t := range im.RepoTags {
			if t != "<none>:<none>" && t != "" {
				tags = append(tags, t)
			}
		}
		out = append(out, protocol.ContainerImage{Engine: engine, ID: im.ID, Tags: tags, SizeBytes: im.Size,
			CreatedAt: time.Unix(im.Created, 0).UTC(), Containers: use[im.ID], Dangling: len(tags) == 0})
	}
	sort.SliceStable(out, func(i, j int) bool { return imageName(out[i]) < imageName(out[j]) })
	return out, nil
}

func imageName(i protocol.ContainerImage) string {
	if len(i.Tags) > 0 {
		return i.Tags[0]
	}
	return "~" + i.ID // untagged last
}

// ParseVolumes reads /volumes; in-use counts come from the containers.
func ParseVolumes(engine string, b []byte, containers []protocol.Container) ([]protocol.ContainerVolume, error) {
	var raw apiVolumes
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	use := map[string]int{}
	for _, c := range containers {
		for _, v := range c.Volumes {
			use[v]++
		}
	}
	out := make([]protocol.ContainerVolume, 0, len(raw.Volumes))
	for _, v := range raw.Volumes {
		vol := protocol.ContainerVolume{Engine: engine, Name: v.Name, Driver: v.Driver, Mountpoint: v.Mountpoint,
			ComposeProject: v.Labels[labelProject], Containers: use[v.Name]}
		if t, ok := parseTime(v.CreatedAt); ok {
			vol.CreatedAt = &t
		}
		out = append(out, vol)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ComposeProjects groups containers by their compose labels.
func ComposeProjects(engine string, containers []protocol.Container, labels map[string]map[string]string) []protocol.ComposeProject {
	byName := map[string]*protocol.ComposeProject{}
	var order []string
	for _, c := range containers {
		if c.ComposeProject == "" {
			continue
		}
		l := labels[c.ID]
		if strings.EqualFold(l[labelOneOff], "true") {
			continue // `compose run` leftovers aren't the project's services
		}
		p := byName[c.ComposeProject]
		if p == nil {
			p = &protocol.ComposeProject{Engine: engine, Name: c.ComposeProject, Services: []string{}}
			byName[c.ComposeProject] = p
			order = append(order, c.ComposeProject)
		}
		if p.WorkingDir == "" {
			p.WorkingDir = l[labelWorkingDir]
		}
		if len(p.ConfigFiles) == 0 && l[labelConfigFiles] != "" {
			for _, f := range strings.Split(l[labelConfigFiles], ",") {
				if f = strings.TrimSpace(f); f != "" {
					p.ConfigFiles = append(p.ConfigFiles, f)
				}
			}
		}
		if c.ComposeService != "" && !contains(p.Services, c.ComposeService) {
			p.Services = append(p.Services, c.ComposeService)
		}
		p.Total++
		if c.State == protocol.ContainerRunning {
			p.Running++
		}
	}
	sort.Strings(order)
	out := make([]protocol.ComposeProject, 0, len(order))
	for _, n := range order {
		p := byName[n]
		sort.Strings(p.Services)
		switch {
		case p.Running == 0:
			p.Status = protocol.ComposeStopped
		case p.Running < p.Total:
			p.Status = protocol.ComposePartial
		default:
			p.Status = protocol.ComposeRunning
		}
		out = append(out, *p)
	}
	return out
}

// ContainerLabels reads the labels of /containers/json (for compose details).
func ContainerLabels(b []byte) map[string]map[string]string {
	var raw []apiContainer
	_ = json.Unmarshal(b, &raw)
	m := make(map[string]map[string]string, len(raw))
	for _, c := range raw {
		m[c.ID] = c.Labels
	}
	return m
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// Inspected is what /containers/{id}/json adds to the list.
type Inspected struct {
	StartedAt, FinishedAt *time.Time
	ExitCode              *int64
	RestartPolicy         string
	Tty                   bool
}

// ParseInspect reads /containers/{id}/json.
func ParseInspect(b []byte) (Inspected, error) {
	var raw apiInspect
	if err := json.Unmarshal(b, &raw); err != nil {
		return Inspected{}, err
	}
	var in Inspected
	if t, ok := parseTime(raw.State.StartedAt); ok {
		in.StartedAt = &t
	}
	if t, ok := parseTime(raw.State.FinishedAt); ok && !raw.State.Running {
		in.FinishedAt = &t
	}
	if !raw.State.Running && in.FinishedAt != nil {
		code := raw.State.ExitCode
		in.ExitCode = &code
	}
	in.RestartPolicy = raw.HostConfig.RestartPolicy.Name
	if in.RestartPolicy == "on-failure" && raw.HostConfig.RestartPolicy.MaximumRetryCount > 0 {
		in.RestartPolicy += ":" + itoa(raw.HostConfig.RestartPolicy.MaximumRetryCount)
	}
	if in.RestartPolicy == "" {
		in.RestartPolicy = "no"
	}
	in.Tty = raw.Config.Tty
	return in, nil
}

// Apply copies what inspect found onto the container.
func (in Inspected) Apply(c *protocol.Container) {
	c.StartedAt, c.FinishedAt, c.ExitCode, c.RestartPolicy = in.StartedAt, in.FinishedAt, in.ExitCode, in.RestartPolicy
}

// ParseStats reads /containers/{id}/stats?stream=false. CPU is a share of
// one core between the engine's two readings (0 when it has only one).
// Memory leaves out the page cache, as `docker stats` does.
func ParseStats(b []byte) (protocol.ContainerStats, error) {
	var raw apiStats
	if err := json.Unmarshal(b, &raw); err != nil {
		return protocol.ContainerStats{}, err
	}
	var s protocol.ContainerStats
	cpu := float64(raw.CPUStats.CPUUsage.TotalUsage) - float64(raw.PreCPUStats.CPUUsage.TotalUsage)
	sys := float64(raw.CPUStats.SystemCPUUsage) - float64(raw.PreCPUStats.SystemCPUUsage)
	if raw.PreCPUStats.SystemCPUUsage > 0 && sys > 0 && cpu > 0 {
		n := raw.CPUStats.OnlineCPUs
		if n < 1 {
			n = 1
		}
		s.CPUPercent = float64(int64(cpu/sys*float64(n)*1000+0.5)) / 10
	}
	mem := raw.MemoryStats.Usage
	cache := raw.MemoryStats.Stats["inactive_file"]
	if cache == 0 {
		cache = raw.MemoryStats.Stats["total_inactive_file"]
	}
	if cache > 0 && cache < mem {
		mem -= cache
	}
	s.MemBytes = mem
	if l := raw.MemoryStats.Limit; l > 0 && l < 1<<62 {
		s.MemLimitBytes = l
	}
	for _, n := range raw.Networks {
		s.NetRxBytes += n.RxBytes
		s.NetTxBytes += n.TxBytes
	}
	s.PIDs = raw.PidsStats.Current
	return s, nil
}

// ParseLogs reads /containers/{id}/logs?timestamps=1: multiplexed frames
// (8-byte header: stream, 0, 0, 0, big-endian length) unless the container
// has a TTY, then plain text. Lines at or before `after` are dropped (the
// engines' since is inclusive); the newest lines are kept within the caps.
func ParseLogs(b []byte, tty bool, after *time.Time) (lines []protocol.ContainerLogLine, truncated bool) {
	add := func(stream string, chunk []byte) {
		for _, l := range bytes.Split(bytes.TrimRight(chunk, "\n"), []byte("\n")) {
			l = bytes.TrimRight(l, "\r")
			text := string(l)
			var at *time.Time
			if ts, rest, ok := strings.Cut(text, " "); ok {
				if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
					t = t.UTC()
					at, text = &t, rest
				}
			} else if t, err := time.Parse(time.RFC3339Nano, text); err == nil {
				t = t.UTC()
				at, text = &t, ""
			}
			if after != nil && at != nil && !at.After(*after) {
				continue
			}
			lines = append(lines, protocol.ContainerLogLine{At: at, Stream: stream, Text: clipText(text, protocol.MaxLogLineLen)})
		}
	}
	if tty || len(b) < 8 || (b[0] != 0 && b[0] != 1 && b[0] != 2) || b[1] != 0 || b[2] != 0 || b[3] != 0 {
		if len(b) > 0 {
			add("stdout", b)
		}
	} else {
		// Frames of one stream may split a line; join consecutive frames per stream.
		var cur []byte
		curStream := ""
		flush := func() {
			if len(cur) > 0 {
				add(curStream, cur)
			}
			cur = nil
		}
		for len(b) >= 8 {
			stream := "stdout"
			if b[0] == 2 {
				stream = "stderr"
			}
			n := int(binary.BigEndian.Uint32(b[4:8]))
			b = b[8:]
			if n > len(b) {
				n = len(b)
			}
			if stream != curStream {
				flush()
				curStream = stream
			}
			cur = append(cur, b[:n]...)
			if n > 0 && b[n-1] == '\n' {
				flush()
			}
			b = b[n:]
		}
		flush()
	}
	size := 0
	for i := len(lines) - 1; i >= 0; i-- {
		size += len(lines[i].Text) + 48
		if size > protocol.MaxLogBytes || len(lines)-i > protocol.MaxLogTail {
			return lines[i+1:], true
		}
	}
	return lines, false
}

func clipText(s string, n int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

func parseTime(s string) (time.Time, bool) {
	if s == "" || strings.HasPrefix(s, "0001-01-01") {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// Counts tallies an engine's containers for its inventory entry.
func Counts(e *protocol.ContainerEngine, containers []protocol.Container) {
	e.Running, e.Stopped, e.Paused = 0, 0, 0
	for _, c := range containers {
		switch c.State {
		case protocol.ContainerRunning, protocol.ContainerRestarting:
			e.Running++
		case protocol.ContainerPaused:
			e.Paused++
		default:
			e.Stopped++
		}
	}
}

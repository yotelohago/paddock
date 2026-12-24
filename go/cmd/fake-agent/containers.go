package main

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Fake Docker: every third fake machine (by hostname) has an engine with a
// small compose project and a few containers; container commands change it.

type fakeDocker struct {
	mu         sync.Mutex
	containers []protocol.Container
	images     []protocol.ContainerImage
	volumes    []protocol.ContainerVolume
}

var dockers sync.Map // *agent -> *fakeDocker

func hasFakeDocker(hostname string) bool {
	h := fnv.New32a()
	h.Write([]byte(hostname))
	return h.Sum32()%3 == 0
}

func (a *agent) docker() *fakeDocker {
	if !hasFakeDocker(a.hostname) {
		return nil
	}
	if d, ok := dockers.Load(a); ok {
		return d.(*fakeDocker)
	}
	now := time.Now().UTC()
	ago := func(h int) time.Time { return now.Add(-time.Duration(h) * time.Hour).Truncate(time.Second) }
	started := ago(5)
	finished, zero := ago(2), int64(0)
	d := &fakeDocker{
		containers: []protocol.Container{
			{Engine: "docker", ID: "c0ffee0000000000000000000000000000000000000000000000000000000001", Name: "shop-web-1", Image: "nginx:1.27-alpine",
				ImageID: "sha256:aa01", State: "running", Status: "Up 5 hours", CreatedAt: ago(48), StartedAt: &started, RestartPolicy: "unless-stopped",
				Ports: []protocol.ContainerPort{{IP: "0.0.0.0", PrivatePort: 80, PublicPort: 8080, Protocol: "tcp"}}, ComposeProject: "shop", ComposeService: "web"},
			{Engine: "docker", ID: "c0ffee0000000000000000000000000000000000000000000000000000000002", Name: "shop-db-1", Image: "postgres:17",
				ImageID: "sha256:aa02", State: "running", Status: "Up 5 hours", CreatedAt: ago(48), StartedAt: &started, RestartPolicy: "unless-stopped",
				Ports: []protocol.ContainerPort{{PrivatePort: 5432, Protocol: "tcp"}}, Volumes: []string{"shop_pgdata"}, ComposeProject: "shop", ComposeService: "db"},
			{Engine: "docker", ID: "c0ffee0000000000000000000000000000000000000000000000000000000003", Name: "backup", Image: "alpine:3.21",
				ImageID: "sha256:aa03", Command: "sh /backup.sh", State: "exited", Status: "Exited (0) 2 hours ago", CreatedAt: ago(30),
				StartedAt: &started, FinishedAt: &finished, ExitCode: &zero, RestartPolicy: "no"},
		},
		images: []protocol.ContainerImage{
			{Engine: "docker", ID: "sha256:aa01", Tags: []string{"nginx:1.27-alpine"}, SizeBytes: 48 << 20, CreatedAt: ago(700)},
			{Engine: "docker", ID: "sha256:aa02", Tags: []string{"postgres:17"}, SizeBytes: 438 << 20, CreatedAt: ago(500)},
			{Engine: "docker", ID: "sha256:aa03", Tags: []string{"alpine:3.21"}, SizeBytes: 8 << 20, CreatedAt: ago(900)},
			{Engine: "docker", ID: "sha256:aa04", SizeBytes: 6 << 20, CreatedAt: ago(2000), Dangling: true},
		},
		volumes: []protocol.ContainerVolume{
			{Engine: "docker", Name: "shop_pgdata", Driver: "local", ComposeProject: "shop"},
			{Engine: "docker", Name: "old-cache", Driver: "local"},
		},
	}
	v, _ := dockers.LoadOrStore(a, d)
	return v.(*fakeDocker)
}

func (d *fakeDocker) engine() protocol.ContainerEngine {
	e := protocol.ContainerEngine{ID: "docker", Kind: "docker", Version: "29.1.0", APIVersion: "1.52", Compose: true, Images: len(d.images)}
	for _, c := range d.containers {
		if c.State == "running" {
			e.Running++
		} else {
			e.Stopped++
		}
	}
	return e
}

func (a *agent) addFakeEngines(inv *protocol.Inventory) {
	if d := a.docker(); d != nil {
		d.mu.Lock()
		inv.ContainerEngines = []protocol.ContainerEngine{d.engine()}
		d.mu.Unlock()
	}
}

// sendContainers answers a container request.
func (a *agent) sendContainers(ctx context.Context, req protocol.ContainerRequest) {
	resp := protocol.ContainerResponse{RequestID: req.RequestID, SampledAt: time.Now().UTC(), Engines: []protocol.ContainerEngine{}}
	d := a.docker()
	if d == nil || (req.Engine != "" && req.Engine != "docker") {
		if req.Engine != "" {
			resp.Error = "no " + req.Engine + " engine on this machine"
		}
		_ = a.send(ctx, protocol.TypeContainerResponse, resp)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	resp.Engines = append(resp.Engines, d.engine())
	if req.Op == protocol.ContainerOpLogs {
		var lines []protocol.ContainerLogLine
		now := time.Now().UTC()
		n := 3
		if req.Since == nil {
			n = min(max(req.Tail, 1), 40)
		}
		for i := n; i > 0; i-- {
			at := now.Add(-time.Duration(i) * time.Second)
			stream := "stdout"
			if a.rng.IntN(6) == 0 {
				stream = "stderr"
			}
			lines = append(lines, protocol.ContainerLogLine{At: &at, Stream: stream,
				Text: fmt.Sprintf("192.0.2.%d - - \"GET /api/items HTTP/1.1\" 200 %d", 10+a.rng.IntN(200), 200+a.rng.IntN(4000))})
		}
		resp.Logs = &protocol.ContainerLogs{Container: req.Container, Lines: lines}
		_ = a.send(ctx, protocol.TypeContainerResponse, resp)
		return
	}
	use := map[string]int{}
	vuse := map[string]int{}
	for _, c := range d.containers {
		ct := c
		use[c.ImageID]++
		for _, v := range c.Volumes {
			vuse[v]++
		}
		if req.Stats && c.State == "running" {
			ct.Stats = &protocol.ContainerStats{CPUPercent: float64(a.rng.IntN(400)) / 10, MemBytes: uint64(20+a.rng.IntN(300)) << 20,
				MemLimitBytes: 4 << 30, NetRxBytes: uint64(a.rng.IntN(1 << 30)), NetTxBytes: uint64(a.rng.IntN(1 << 28))}
		}
		resp.Containers = append(resp.Containers, ct)
	}
	for _, im := range d.images {
		im.Containers = use[im.ID]
		resp.Images = append(resp.Images, im)
	}
	for _, v := range d.volumes {
		v.Containers = vuse[v.Name]
		resp.Volumes = append(resp.Volumes, v)
	}
	proj := protocol.ComposeProject{Engine: "docker", Name: "shop", WorkingDir: "/srv/shop", ConfigFiles: []string{"/srv/shop/compose.yaml"}}
	for _, c := range d.containers {
		if c.ComposeProject == "shop" {
			proj.Total++
			proj.Services = append(proj.Services, c.ComposeService)
			if c.State == "running" {
				proj.Running++
			}
		}
	}
	sort.Strings(proj.Services)
	proj.Status = map[bool]string{true: "running", false: "partial"}[proj.Running == proj.Total]
	if proj.Running == 0 {
		proj.Status = "stopped"
	}
	if proj.Total > 0 {
		resp.ComposeProjects = []protocol.ComposeProject{proj}
	}
	_ = a.send(ctx, protocol.TypeContainerResponse, resp)
}

// applyContainer changes the fake engine like the command would.
func (a *agent) applyContainer(raw json.RawMessage) (string, error) {
	args, err := protocol.ParseContainerArgs(raw)
	if err != nil {
		return "", err
	}
	d := a.docker()
	if d == nil || args.Engine != "docker" {
		return "", fmt.Errorf("no %s engine on this machine", args.Engine)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now().UTC()
	find := func(ref string) int {
		for i, c := range d.containers {
			if c.Name == ref || strings.HasPrefix(c.ID, ref) {
				return i
			}
		}
		return -1
	}
	set := func(i int, state string) {
		d.containers[i].State = state
		if state == "running" {
			d.containers[i].StartedAt, d.containers[i].Status, d.containers[i].FinishedAt, d.containers[i].ExitCode = &now, "Up 1 second", nil, nil
		} else {
			code := int64(0)
			if args.Action == protocol.ContainerKill {
				code = 137
			}
			d.containers[i].FinishedAt, d.containers[i].ExitCode, d.containers[i].Status = &now, &code, fmt.Sprintf("Exited (%d) 1 second ago", code)
		}
	}
	switch args.Action {
	case protocol.ContainerStart, protocol.ContainerRestart, protocol.ContainerStop, protocol.ContainerKill, protocol.ContainerRemove:
		i := find(args.Container)
		if i < 0 {
			return "", fmt.Errorf("No such container: %s", args.Container)
		}
		switch args.Action {
		case protocol.ContainerStart, protocol.ContainerRestart:
			set(i, "running")
		case protocol.ContainerStop, protocol.ContainerKill:
			set(i, "exited")
		case protocol.ContainerRemove:
			if d.containers[i].State == "running" && !args.Force {
				return "", fmt.Errorf("cannot remove container %s: container is running: stop the container before removing or force remove", args.Container)
			}
			d.containers = append(d.containers[:i], d.containers[i+1:]...)
		}
	case protocol.ContainerComposeUp, protocol.ContainerComposeRestart, protocol.ContainerComposeDown:
		for i, c := range d.containers {
			if c.ComposeProject == args.Project {
				set(i, map[bool]string{true: "exited", false: "running"}[args.Action == protocol.ContainerComposeDown])
			}
		}
	case protocol.ContainerImageRemove:
		for i, im := range d.images {
			if im.ID == args.Image || (len(im.Tags) > 0 && im.Tags[0] == args.Image) {
				d.images = append(d.images[:i], d.images[i+1:]...)
				return "Deleted: " + im.ID + "\n", nil
			}
		}
		return "", fmt.Errorf("No such image: %s", args.Image)
	case protocol.ContainerRun:
		name := args.Run.Name
		if name == "" {
			name = fmt.Sprintf("fake_%d", a.rng.IntN(1000))
		}
		if find(name) >= 0 {
			return "", fmt.Errorf("Conflict. The container name \"/%s\" is already in use", name)
		}
		c := protocol.Container{Engine: "docker", ID: fmt.Sprintf("%064x", a.rng.Uint64()), Name: name, Image: args.Run.Image, State: "running",
			Status: "Up 1 second", CreatedAt: now, StartedAt: &now, RestartPolicy: args.Run.Restart}
		d.containers = append(d.containers, c)
		return c.ID + "\n", nil
	}
	return args.Describe() + ": done\n", nil
}

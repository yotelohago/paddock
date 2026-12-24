package containers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Plan is how a `container` command is carried out: an Engine API call, or
// a CLI argv (compose and run) for the agent's runner, which streams its
// output. Never a shell string.
type Plan struct {
	API  func(ctx context.Context, out func(string)) error
	Argv []string
	Env  []string
	// RunAs: the user the CLI runs as, the engine's owner ("": root).
	RunAs string
}

// Plan checks the args again (agents never trust the hub's check) and
// prepares the action.
func (m *Manager) Plan(ctx context.Context, raw json.RawMessage) (Plan, error) {
	a, err := protocol.ParseContainerArgs(raw)
	if err != nil {
		return Plan{}, err
	}
	e, err := m.Engine(ctx, a.Engine)
	if err != nil {
		return Plan{}, err
	}
	cl := NewClient(e.Socket)
	api := func(f func(ctx context.Context, out func(string)) error) (Plan, error) { return Plan{API: f}, nil }
	ct := "/containers/" + a.Container
	switch a.Action {
	case protocol.ContainerStart:
		return api(func(ctx context.Context, out func(string)) error {
			if err := cl.Post(ctx, ct+"/start", nil, nil); err != nil {
				return err
			}
			out("started " + a.Container + "\n")
			return nil
		})
	case protocol.ContainerStop, protocol.ContainerRestart:
		return api(func(ctx context.Context, out func(string)) error {
			if err := cl.Post(ctx, ct+"/"+a.Action, url.Values{"t": {"10"}}, nil); err != nil {
				return err
			}
			out(map[string]string{"stop": "stopped ", "restart": "restarted "}[a.Action] + a.Container + "\n")
			return nil
		})
	case protocol.ContainerKill:
		return api(func(ctx context.Context, out func(string)) error {
			if err := cl.Post(ctx, ct+"/kill", nil, nil); err != nil {
				return err
			}
			out("killed " + a.Container + "\n")
			return nil
		})
	case protocol.ContainerRemove:
		return api(func(ctx context.Context, out func(string)) error {
			q := url.Values{}
			if a.Force {
				q.Set("force", "true")
			}
			if err := cl.Delete(ctx, ct, q, nil); err != nil {
				return err
			}
			out("removed " + a.Container + "\n")
			return nil
		})
	case protocol.ContainerImageRemove:
		return api(func(ctx context.Context, out func(string)) error {
			q := url.Values{}
			if a.Force {
				q.Set("force", "true")
			}
			var body bytes.Buffer
			if err := cl.Delete(ctx, "/images/"+a.Image, q, func(b []byte) { body.Write(b) }); err != nil {
				return err
			}
			var rows []map[string]string
			_ = json.Unmarshal(body.Bytes(), &rows)
			for _, r := range rows {
				for k, v := range r {
					out(k + " " + v + "\n")
				}
			}
			if len(rows) == 0 {
				out("removed " + a.Image + "\n")
			}
			return nil
		})
	case protocol.ContainerImagePull:
		return api(func(ctx context.Context, out func(string)) error { return pull(ctx, cl, a.Image, out) })
	case protocol.ContainerComposeUp, protocol.ContainerComposeDown, protocol.ContainerComposeRestart, protocol.ContainerComposePull:
		p, err := m.ComposeProject(ctx, e, a.Project)
		if err != nil {
			return Plan{}, err
		}
		return m.composePlan(e, p, a.Action)
	case protocol.ContainerRun:
		return m.runPlan(e, *a.Run)
	}
	return Plan{}, fmt.Errorf("unknown action %q", a.Action)
}

// pull pulls an image, relaying the engine's progress (one line per status
// change, not every byte count).
func pull(ctx context.Context, cl *Client, ref string, out func(string)) error {
	q := url.Values{"fromImage": {ref}}
	if !hasTagOrDigest(ref) {
		q.Set("tag", "latest") // without a tag the engine pulls every tag
	}
	var buf bytes.Buffer
	var pullErr error
	last := map[string]string{}
	flush := func(final bool) {
		for {
			line, err := buf.ReadBytes('\n')
			if err != nil {
				if final && len(line) > 0 {
					handlePullLine(line, last, out, &pullErr)
				} else {
					buf.Write(line)
				}
				return
			}
			handlePullLine(line, last, out, &pullErr)
		}
	}
	err := cl.Post(ctx, "/images/create", q, func(b []byte) { buf.Write(b); flush(false) })
	flush(true)
	if err != nil {
		return err
	}
	return pullErr
}

func handlePullLine(line []byte, last map[string]string, out func(string), pullErr *error) {
	var m struct {
		Status string `json:"status"`
		ID     string `json:"id"`
		Error  string `json:"error"`
	}
	if json.Unmarshal(bytes.TrimSpace(line), &m) != nil {
		return
	}
	if m.Error != "" {
		*pullErr = errors.New(clipText(m.Error, 300))
		return
	}
	if m.Status == "" || last[m.ID] == m.Status {
		return
	}
	last[m.ID] = m.Status
	if m.ID != "" {
		out(m.ID + ": " + m.Status + "\n")
	} else {
		out(m.Status + "\n")
	}
}

func hasTagOrDigest(ref string) bool {
	if strings.Contains(ref, "@") || strings.HasPrefix(ref, "sha256:") {
		return true
	}
	last := ref[strings.LastIndex(ref, "/")+1:]
	return strings.Contains(last, ":")
}

func composeVerb(action string) []string {
	switch action {
	case protocol.ContainerComposeUp:
		return []string{"up", "-d"}
	case protocol.ContainerComposeDown:
		return []string{"down"}
	case protocol.ContainerComposeRestart:
		return []string{"restart"}
	}
	return []string{"pull"}
}

// composePlan: the compose CLI on the project's own directory and files
// (from its labels), talking to the engine's socket. A user's engine: the
// CLI runs as that user, who controls those files anyway. Root's engine:
// compose runs as root, so the directory and every file must be ones only
// root can change; a user's compose file could otherwise have root read
// /etc/shadow into a build, or mount anything.
func (m *Manager) composePlan(e Engine, p protocol.ComposeProject, action string) (Plan, error) {
	if e.ownerErr != nil {
		return Plan{}, fmt.Errorf("can't tell whose engine %s is: %v", e.ID, e.ownerErr)
	}
	if p.WorkingDir == "" || !filepath.IsAbs(p.WorkingDir) {
		return Plan{}, fmt.Errorf("compose project %s doesn't say where it lives (no working_dir label)", p.Name)
	}
	if st, err := os.Stat(p.WorkingDir); err != nil || !st.IsDir() {
		return Plan{}, fmt.Errorf("the project's directory %s isn't there anymore", p.WorkingDir)
	}
	rootOnly := func(path string) error {
		if e.Owner != "" {
			return nil
		}
		if err := m.rootOwned(path); err != nil {
			return fmt.Errorf("compose for the machine's engine runs as root, so only on projects only root can change: %v", err)
		}
		return nil
	}
	if err := rootOnly(p.WorkingDir); err != nil {
		return Plan{}, err
	}
	opts := []string{"-p", p.Name, "--project-directory", p.WorkingDir}
	for _, f := range p.ConfigFiles {
		if !filepath.IsAbs(f) {
			f = filepath.Join(p.WorkingDir, f)
		}
		if _, err := os.Stat(f); err != nil {
			return Plan{}, fmt.Errorf("the project's compose file %s isn't there anymore", f)
		}
		if err := rootOnly(f); err != nil {
			return Plan{}, err
		}
		opts = append(opts, "-f", f)
	}
	opts = append(opts, composeVerb(action)...)
	tool, err := m.composeTool(e.Owner)
	if err != nil {
		return Plan{}, err
	}
	switch tool {
	case "docker compose":
		return Plan{Argv: append([]string{"docker", "-H", "unix://" + e.Socket, "compose"}, opts...), RunAs: e.Owner}, nil
	case "docker-compose":
		return Plan{Argv: append([]string{"docker-compose"}, opts...), Env: []string{"DOCKER_HOST=unix://" + e.Socket}, RunAs: e.Owner}, nil
	}
	return Plan{}, errors.New("no compose tool on this machine (install the docker compose plugin or docker-compose)")
}

// runPlan: `<cli> run -d …` against the engine's socket, as the engine's
// owner (the CLI a user installed runs with only their rights).
func (m *Manager) runPlan(e Engine, spec protocol.ContainerRunSpec) (Plan, error) {
	if e.ownerErr != nil {
		return Plan{}, fmt.Errorf("can't tell whose engine %s is: %v", e.ID, e.ownerErr)
	}
	if e.Kind == protocol.EnginePodman {
		if _, err := m.lookPath(e.Owner, "podman"); err == nil {
			return Plan{Argv: append([]string{"podman", "--url", "unix://" + e.Socket}, spec.RunArgv()...), RunAs: e.Owner}, nil
		}
	}
	if _, err := m.lookPath(e.Owner, "docker"); err == nil {
		return Plan{Argv: append([]string{"docker", "-H", "unix://" + e.Socket}, spec.RunArgv()...), RunAs: e.Owner}, nil
	}
	return Plan{}, fmt.Errorf("no %s command-line tool on this machine to run the container", e.Kind)
}

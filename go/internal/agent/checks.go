package agent

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Freshness and port checks (SPEC C1). Paths: modification times only, never
// contents. Ports: this machine only (127.0.0.1 and ::1), never other hosts.

const (
	maxWatchedFiles  = 100
	maxWatchedPorts  = 50
	maxFolderEntries = 20000
	portTimeout      = 1500 * time.Millisecond
	// fileCheckTimeout bounds a heartbeat's file checks: a path on a hung
	// network mount (a "hard" NFS mount hangs forever) is reported as not
	// responding instead of holding the heartbeat. While its check is still
	// stuck, later heartbeats don't start another one.
	fileCheckTimeout = 3 * time.Second
	// maxFileProbes caps checks still running (stuck) across heartbeats.
	maxFileProbes = 2 * maxWatchedFiles
)

const (
	errNotResponding = "not responding (its filesystem may be hung)"
	errAutomounted   = "not checked: the path is under an automount point (/net, autofs), and looking it up would mount a filesystem"
	errNetworkShare  = "not checked: the path is on a network share (\\\\server\\share or a network drive), and looking it up would connect this machine to that server"
)

var (
	// checkFileFn and automountPoints: replaced in tests.
	checkFileFn     = checkFile
	automountPoints = platform.AutomountPoints

	fileProbeMu  sync.Mutex
	fileInflight = map[string]bool{}
)

func checkFile(path string, now time.Time) protocol.FileState {
	st := protocol.FileState{Path: path}
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		st.AgeSec = protocol.MissingFileAgeSec
		return st
	}
	if err != nil {
		st.Error = err.Error()
		return st
	}
	st.Exists = true
	newest := fi.ModTime()
	if fi.IsDir() {
		st.Folder = true
		if entries, err := os.ReadDir(path); err == nil {
			for i, e := range entries {
				if i >= maxFolderEntries {
					break
				}
				if info, err := e.Info(); err == nil && info.ModTime().After(newest) {
					newest = info.ModTime()
				}
			}
		} else {
			st.Error = err.Error()
		}
	}
	st.AgeSec = max(0, int64(now.Sub(newest)/time.Second))
	return st
}

func checkPort(ctx context.Context, port int) protocol.PortState {
	st := protocol.PortState{Port: port}
	d := net.Dialer{Timeout: portTimeout}
	for _, host := range []string{"127.0.0.1", "::1"} {
		start := time.Now()
		c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
		if err == nil {
			c.Close()
			st.Open, st.LatencyMs = true, time.Since(start).Milliseconds()
			return st
		}
	}
	return st
}

// probeFiles checks paths concurrently, each at most once at a time, all
// within fileCheckTimeout (see fileCheckTimeout). Paths that would trigger
// an automount, or on Windows a network share, aren't looked at: an unsigned
// watch from the hub mustn't make this machine mount or connect to a share on
// any host a path names (/net/<host>, \\<host>\share), nor hang on one.
func probeFiles(files []protocol.WatchFile, now time.Time, timeout time.Duration) []protocol.FileState {
	if len(files) == 0 {
		return nil
	}
	points := automountPoints()
	out := make([]protocol.FileState, len(files))
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var wg sync.WaitGroup
	for i, f := range files {
		out[i] = protocol.FileState{Path: f.Path}
		fileProbeMu.Lock()
		busy := fileInflight[f.Path] || len(fileInflight) >= maxFileProbes
		if !busy {
			fileInflight[f.Path] = true
		}
		fileProbeMu.Unlock()
		if busy {
			out[i].Error = errNotResponding
			continue
		}
		ch := make(chan protocol.FileState, 1)
		go func(path string) {
			var st protocol.FileState
			if reachesAutomount(path, points) {
				st = protocol.FileState{Path: path, Error: errAutomounted}
			} else if reachesNetworkShare(path) {
				st = protocol.FileState{Path: path, Error: errNetworkShare}
			} else {
				st = checkFileFn(path, now)
			}
			fileProbeMu.Lock()
			delete(fileInflight, path)
			fileProbeMu.Unlock()
			ch <- st
		}(f.Path)
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			select {
			case st := <-ch:
				out[i] = st
			case <-ctx.Done():
				out[i].Error = errNotResponding
			}
		}(i)
	}
	wg.Wait()
	return out
}

// reachesAutomount: path, or a symlink on the way to it, leads below /net,
// /Network or an autofs mount point. Symlinks are resolved one component at
// a time, each prefix checked before it's looked up.
func reachesAutomount(path string, points []string) bool {
	if runtime.GOOS == "windows" || !strings.HasPrefix(path, "/") {
		return false
	}
	points = append([]string{"/net", "/Network"}, points...)
	under := func(p string) bool {
		for _, m := range points {
			if m == "/" || m == "" {
				continue
			}
			if runtime.GOOS == "darwin" { // case-insensitive filesystem
				if strings.EqualFold(p, m) || len(p) > len(m) && strings.EqualFold(p[:len(m)], m) && p[len(m)] == '/' {
					return true
				}
			} else if p == m || strings.HasPrefix(p, m+"/") {
				return true
			}
		}
		return false
	}
	rest := strings.Split(strings.Trim(filepath.Clean(path), "/"), "/")
	cur := "/"
	for hops := 0; len(rest) > 0; {
		next := filepath.Join(cur, rest[0])
		rest = rest[1:]
		if under(next) {
			return true
		}
		fi, err := os.Lstat(next)
		if err != nil {
			return false // missing or unreadable: checkFile reports it
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			cur = next
			continue
		}
		if hops++; hops > 40 {
			return false
		}
		target, err := os.Readlink(next)
		if err != nil {
			return false
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(cur, target)
		}
		rest = append(strings.Split(strings.Trim(filepath.Clean(target), "/"), "/"), rest...)
		cur = "/"
	}
	return false
}

// sampleChecks reports the watched paths and ports (nil when none).
func (w *serviceWatch) sampleChecks(ctx context.Context, now time.Time) ([]protocol.FileState, []protocol.PortState) {
	w.mu.Lock()
	files := append([]protocol.WatchFile(nil), w.files...)
	ports := append([]protocol.WatchPort(nil), w.ports...)
	w.mu.Unlock()
	fs := probeFiles(files, now, fileCheckTimeout)
	if len(ports) == 0 {
		return fs, nil
	}
	ps := make([]protocol.PortState, len(ports))
	var wg sync.WaitGroup
	for i, p := range ports {
		wg.Add(1)
		go func() { defer wg.Done(); ps[i] = checkPort(ctx, p.Port) }()
	}
	wg.Wait()
	return fs, ps
}

func (w *serviceWatch) setChecks(files []protocol.WatchFile, ports []protocol.WatchPort) {
	var fk []protocol.WatchFile
	seenF := map[string]bool{}
	for _, f := range files {
		if protocol.ValidWatchPath(f.Path) == nil && !seenF[f.Path] && len(fk) < maxWatchedFiles {
			seenF[f.Path] = true
			fk = append(fk, f)
		}
	}
	var pk []protocol.WatchPort
	seenP := map[int]bool{}
	for _, p := range ports {
		if p.Port >= 1 && p.Port <= 65535 && !seenP[p.Port] && len(pk) < maxWatchedPorts {
			seenP[p.Port] = true
			pk = append(pk, p)
		}
	}
	w.mu.Lock()
	w.files, w.ports = fk, pk
	w.mu.Unlock()
}

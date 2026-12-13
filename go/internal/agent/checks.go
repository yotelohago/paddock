package agent

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Freshness and port checks (SPEC C1). Paths: modification times only, never
// contents. Ports: this machine only (127.0.0.1 and ::1), never other hosts.

const (
	maxWatchedFiles  = 100
	maxWatchedPorts  = 50
	maxFolderEntries = 20000
	portTimeout      = 1500 * time.Millisecond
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

// sampleChecks reports the watched paths and ports (nil when none).
func (w *serviceWatch) sampleChecks(ctx context.Context, now time.Time) ([]protocol.FileState, []protocol.PortState) {
	w.mu.Lock()
	files := append([]protocol.WatchFile(nil), w.files...)
	ports := append([]protocol.WatchPort(nil), w.ports...)
	w.mu.Unlock()
	var fs []protocol.FileState
	for _, f := range files {
		fs = append(fs, checkFile(f.Path, now))
	}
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
